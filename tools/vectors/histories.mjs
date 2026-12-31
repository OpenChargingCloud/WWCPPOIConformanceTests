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

import { CONTEXT, CONTEXTS, CSHARP, EV_TALER_DOC, SPEC, TYPESCRIPT, anchor, deviation, fail, without } from '../lib/config.mjs';
import { ed25519, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { RAW, canonical, copyOf, eTagsOf, effectiveTreeOf, etagText, hashOf, mth, numberOf, parseRaw, skeletonOf } from '../lib/encoding.mjs';
import { headSelectionControl } from '../lib/head-selection-control.mjs';
import { bestCommonAncestorsOf, flatten, mergeControl } from '../lib/merge-control.mjs';
import { evTalerOfTheExample, ids, quoted, vectorFile } from '../lib/io.mjs';
import {
    attestationSignatureInput, certificateSignatureInput, changeSetIdOf, changeSetSignatureInput,
    checkpointAsSigned, checkpointIdOf, commitAsSigned, commitIdOf, commitLeafOf, commitSignatureInput,
    keyOf, keyStatementSignatureInput, roleSignatureInput, seedOf,
} from '../lib/poi.mjs';


// ---- Applying a change set to the content, as far as the histories below need it (4) -------------------------------
//
// What a change set leads to, so that its afterETags and the ETags of its commit can be calculated: the changes as given,
// lastChange set as section 4 says, of the entity changed and of every entity embedding it, and of the roaming network.
// Nothing is checked here: a change set the implementations refuse is made as whoever made it would make it.

const PARTY_ARRAYS = {
    ChargingStationOperator:           'chargingStationOperators',
    EMobilityProvider:                 'eMobilityProviders',
    GridOperator:                      'gridOperators',
    ParkingOperator:                   'parkingOperators',
    ChargingStationManufacturer:       'chargingStationManufacturers',
    EnergyMeterManufacturer:           'energyMeterManufacturers',
    TransparencySoftwareManufacturer:  'transparencySoftwareManufacturers',
    ConformityAssessmentBody:          'conformityAssessmentBodies',
};

/** Entities of a party without timestamps, by the type of their party and the array of it holding them (4, Timestamps). */
const PARTY_CHILDREN = {
    ChargingStationModel:   [ 'ChargingStationManufacturer', 'chargingStationModels' ],
    EnergyMeterModel:       [ 'EnergyMeterManufacturer',     'energyMeterModels' ],
    ConformityCertificate:  [ 'ConformityAssessmentBody',    'certificates' ],
    TransparencySoftware:   [ 'TransparencySoftwareManufacturer', 'transparencySoftware' ],
    GridConnectionPoint:    [ 'GridOperator',                'gridConnectionPoints' ],
};

/**
 * Entities a party embeds, by their type: the types of the parties embedding them, the array of a party holding them,
 * whether they have timestamps (4, Timestamps: a parking product has none). The groups of e-mobility providers alone: a
 * group of a charging station operator is not made here but an EVSE group.
 */
const EMBEDDED = {
    ChargingTariffOffer:   [ [ 'ChargingStationOperator', 'EMobilityProvider' ], 'chargingTariffOffers',   true ],
    ChargingStationGroup:  [ [ 'EMobilityProvider' ],                            'chargingStationGroups',  true ],
    ChargingPoolGroup:     [ [ 'EMobilityProvider' ],                            'chargingPoolGroups',     true ],
    ParkingGarage:         [ [ 'ParkingOperator' ],                              'parkingGarages',         true ],
    ParkingSpace:          [ [ 'ParkingOperator', 'ChargingStationOperator' ],   'parkingSpaces',          true ],
    ParkingSpaceTemplate:  [ [ 'ParkingOperator' ],                              'parkingSpaceTemplates',  true ],
    ParkingSensor:         [ [ 'ParkingOperator' ],                              'parkingSensors',         true ],
    ParkingSpaceGroup:     [ [ 'ParkingOperator' ],                              'parkingSpaceGroups',     true ],
    ParkingProduct:        [ [ 'ParkingOperator' ],                              'parkingProducts',        false ],
    EnergyMeterTemplate:   [ [ 'GridOperator', 'ChargingStationOperator' ],      'energyMeterTemplates',   true ],
};

/** A copy of JSON as this script holds it, its numbers as written. */
const byId = (array, id) => (array ?? []).find(entity => entity['@id'] === id);

/** Where a change finds its entity: the object holding the array of it, the array, the entity, what embeds it. */
function placeOf(content, change) {

    const { kind, entityType: type, entityId: id, parentEntityType: parentType, parentEntityId: parentId } = change;

    if (type === 'RoamingNetwork')
        return { entity: content, embedding: [], timestamps: true };

    if (type === 'RoamingNetworkOperator')
        return { entity: content.operator, embedding: [], timestamps: true };

    if (PARTY_ARRAYS[type] !== undefined)
        return { holder: content, property: PARTY_ARRAYS[type], entity: byId(content[PARTY_ARRAYS[type]], id), embedding: [], timestamps: true };

    if (PARTY_CHILDREN[type] !== undefined) {
        const [ partyType, property ] = PARTY_CHILDREN[type];
        const party = parentId !== undefined ? byId(content[PARTY_ARRAYS[partyType]], parentId)
                                             : (content[PARTY_ARRAYS[partyType]] ?? []).find(candidate => byId(candidate[property], id) !== undefined);
        return { holder: party, property, entity: byId(party?.[property], id), embedding: [ party ], timestamps: false };
    }

    // An entity a party embeds: of the party an Add names as its parent, else of the one holding it.
    if (EMBEDDED[type] !== undefined) {
        const [ partyTypes, property, timestamps ] = EMBEDDED[type];
        const party = kind === 'Add' ? (partyTypes.includes(parentType) ? byId(content[PARTY_ARRAYS[parentType]], parentId) : undefined)
                                     : partyTypes.flatMap(partyType => content[PARTY_ARRAYS[partyType]] ?? []).find(candidate => byId(candidate[property], id) !== undefined);
        return { holder: party ?? fail(`section 7: no party of the ${type} ${id}`), property, entity: byId(party[property], id), embedding: [ party ], timestamps };
    }

    // A group of an e-mobility provider while one has it, else of the charging station operator its identification names,
    // as the type compares it: DE-XYZ*G names the group DE*XYZ*G (9.3).
    const provider = type === 'EVSEGroup' ? (content.eMobilityProviders ?? []).find(candidate => kind === 'Add' ? parentType === 'EMobilityProvider' && candidate['@id'] === parentId
                                                                                                                 : byId(candidate.EVSEGroups, id) !== undefined)
                                          : undefined;
    if (provider !== undefined)
        return { holder: provider, property: 'EVSEGroups', entity: byId(provider.EVSEGroups, id), embedding: [ provider ], timestamps: true };

    const named    = id.replace(/^([A-Z]{2})-/, '$1*');
    const operator = (content.chargingStationOperators ?? []).filter(candidate => named.startsWith(candidate['@id'] + '*')).sort((left, right) => right['@id'].length - left['@id'].length)[0]
                         ?? fail(`section 7: no charging station operator of the ${type} ${id}`);

    // Templates and charging tariffs of a charging station operator (9.1), named by their identification as a pool is.
    const ofOperator = { EVSETemplate: 'EVSETemplates', ChargingStationTemplate: 'chargingStationTemplates', ChargingPoolTemplate: 'chargingPoolTemplates',
                         ChargingTariffTemplate: 'chargingTariffTemplates', ChargingTariff: 'chargingTariffs' }[type];
    if (ofOperator !== undefined)
        return { holder: operator, property: ofOperator, entity: byId(operator[ofOperator], named), embedding: [ operator ], timestamps: true };

    if (type === 'EVSEGroup' || type === 'ChargingPool') {
        const property = type === 'EVSEGroup' ? 'EVSEGroups' : 'chargingPools';
        return { holder: operator, property, entity: byId(operator[property], named), embedding: [ operator ], timestamps: true };
    }

    const pools    = operator.chargingPools ?? [];
    const stations = pools.flatMap(pool => (pool.chargingStations ?? []).map(station => ({ pool, station })));

    if (type === 'ChargingStation') {
        const pool = kind === 'Add' ? byId(pools, parentId) : stations.find(({ station }) => station['@id'] === id)?.pool;
        return { holder: pool, property: 'chargingStations', entity: byId(pool?.chargingStations, id), embedding: [ pool, operator ], timestamps: true };
    }

    if (type === 'EVSE') {
        const { pool, station } = (kind === 'Add' ? stations.find(({ station }) => station['@id'] === parentId) : stations.find(({ station }) => byId(station.EVSEs, id) !== undefined))
                                      ?? fail(`section 7: no charging station of the EVSE ${id}`);
        return { holder: station, property: 'EVSEs', entity: byId(station.EVSEs, id), embedding: [ station, pool, operator ], timestamps: true };
    }

    fail(`section 7: changes of a ${type} are not made here`);

}

/**
 * The content a change set leads to. What it changes and adds is stamped with its createdAt, but no lastChange goes back:
 * a change set created before the lastChange of the roaming network of the version it is applied to - one rebased onto a
 * later head - is stamped with that lastChange (POI3-ISSUES.md S5; WWCP_POI `12e993a`), the created of what it adds
 * without one too.
 */
function applied(before, changes, createdAt) {

    const content = copyOf(before);
    const stamp   = typeof before.lastChange === 'string' && before.lastChange > createdAt ? before.lastChange : createdAt;

    for (const change of changes) {

        const place = placeOf(content, change);

        switch (change.kind) {

            case 'Add': {
                const entity = copyOf(change.newValue);
                if (place.timestamps) {
                    entity.created    ??= stamp;
                    entity.lastChange   = stamp;
                }
                place.holder[place.property] = [ ...(place.holder[place.property] ?? []), entity ].sort((left, right) => left['@id'] < right['@id'] ? -1 : 1);
                break;
            }

            case 'Remove':
                place.holder[place.property] = place.holder[place.property].filter(entity => entity !== place.entity);
                if (place.holder[place.property].length === 0)
                    delete place.holder[place.property];
                break;

            case 'UpdateProperty':
            case 'RemoveProperty':
                if (change.kind === 'UpdateProperty')
                    place.entity[change.propertyName] = copyOf(change.newValue);
                else
                    delete place.entity[change.propertyName];
                if (place.timestamps)
                    place.entity.lastChange = stamp;
                break;

            case 'AddElement': {
                const elemProp = change.elementPath[0].propertyName;
                place.entity[elemProp] = [ ...(place.entity[elemProp] ?? []), copyOf(change.newValue) ]
                    .sort((left, right) => (left?.['@id'] ?? left) < (right?.['@id'] ?? right) ? -1 : 1);
                if (place.timestamps)
                    place.entity.lastChange = stamp;
                break;
            }

            default:
                fail(`section 7: ${change.kind} is not made here`);

        }

        for (const embedding of place.embedding)
            embedding.lastChange = stamp;

    }

    content.lastChange = stamp;

    return content;

}

/** The effective content of a version is its content only without templates and charging tariffs (8.1). */
function checkEffective(content) {
    const text = canonical(content);
    for (const name of [ '"templateIds"', '"chargingTariffs"', '"chargingTariffIds"', 'Templates"' ])
        if (text.includes(name))
            fail(`section 7: the effective content of a version with ${name} is not calculated here`);
    return content;
}


// ---- A history the generator makes, and the steps taking it -------------------------------------------------------

/**
 * A history of a roaming network from the genesis of its first epoch: its documents by name (JSON text), the steps that
 * take them, its head. `prepare` makes a commit of the head, `take` takes one, `checkpoint` makes the next checkpoint of
 * the head, `nextEpoch` starts the epoch its final checkpoint names.
 */
/** The digest of a price statement (12.1): SHA-256 of the canonical JSON of it without its value, in hex. */
const statementDigestOf = (statement) => sha256(utf8(canonical(without(statement, 'value'))));

/** Price statements in the order a checkpoint names them (12.3): of their entity types and identifications, then sequences. */
const inStatementOrder = (statements) => [ ...statements ].sort((left, right) =>
    left.entityType < right.entityType ? -1 : left.entityType > right.entityType ? 1 :
    left.entityId   < right.entityId   ? -1 : left.entityId   > right.entityId   ? 1 : left.sequence - right.sequence);

/** Status statements in the order a checkpoint names them (12.6): of their entity types and identifications, then
 *  sequences, then digests. */
const inStatusOrder = (statements) => [ ...statements ].sort((left, right) =>
    left.entityType < right.entityType ? -1 : left.entityType > right.entityType ? 1 :
    left.entityId   < right.entityId   ? -1 : left.entityId   > right.entityId   ? 1 :
    left.sequence !== right.sequence ? left.sequence - right.sequence :
    statementDigestOf(left) < statementDigestOf(right) ? -1 : statementDigestOf(left) > statementDigestOf(right) ? 1 : 0);

function generatedHistory(id, description, genesis, leader) {

    const documents  = {};
    const steps      = [];
    const text       = (value) => canonical(value);

    const signedInRole = (context, name, signed, signers, signedAt) =>
        signers.map(({ key, role = 'roamingNetworkOperator', signer = leader.signer }) => {
            const signature = { role, signer, signedAt, algorithm: key.algorithm, keyId: key.id };
            return { ...signature, value: key.sign(roleSignatureInput(context, signature, name, signed)) };
        });

    // A signer naming `changeSetSignatures` (the keys of the signatures of the change set it covers, in that order) signs
    // under commitSignature/v2, every other one under commitSignature/v1 (5.4).
    const signCommit = (commit, signers, signedAt) =>
        ({ ...commit, signatures: signers.map(({ key, role = 'roamingNetworkOperator', signer = leader.signer, changeSetSignatures }) => {
            const signature = { role, signer, signedAt, algorithm: key.algorithm, keyId: key.id, ...(changeSetSignatures === undefined ? {} : { changeSetSignatures }) };
            return { ...signature, value: key.sign(commitSignatureInput(signature, commit)) };
        }) });

    let epoch      = { number: 1, hash: 'sha256' };
    let head;

    const genesisCommit = (content, more = {}) => {
        const commit = { roamingNetworkId: content['@id'], revision: 0, eTags: eTagsOf(checkEffective(content)), ...more };
        return { '@id': commitIdOf(commit, epoch.hash), ...commit };
    };

    {
        const commit = signCommit(genesisCommit(genesis), [ { key: leader.key } ], genesis.created);
        documents.genesis = text({ commit, roamingNetwork: genesis });
        steps.push({ op: 'fromSnapshot', document: 'genesis' });
        head = { content: genesis, commit, versions: [ { commit, content: genesis } ], checkpoints: [] };
    }

    const history = {

        id, description, documents,

        get head()   { return head; },
        get epoch()  { return epoch; },

        /** The steps so far, and the given ones after them. */
        steps: (...more) => [ ...steps.map(step => ({ ...step })), ...more ],

        /** The step that checks the head as the generator calculated it. */
        expectHead: () => ({ op: 'expectHead', epoch: epoch.number, revision: head.commit.revision, commitId: head.commit['@id'], eTags: head.commit.eTags.map(eTag => etagText(eTag, id)) }),

        /** The content of the version of a revision of the epoch. */
        contentAt: (revision) => (head.versions.find(version => version.commit.revision === revision) ?? fail(`${id}: no version of the revision ${revision}`)).content,

        /**
         * A commit of a change set made for the head, or for the content `before`: its changes, signed by the given keys,
         * leading to what they lead to, or to `content` where given.
         */
        // `preconditions` as written; `given`, the change set as the commit gives it, of the one written - identified and
        // signed as written, the change set and the commit, as WWCP_POI3 writes it again; `identifiedAsGiven`, the change
        // set identified and signed as given instead, the commit still as written; `commitAsGiven`, the change set
        // identified and signed as written, the commit identified and signed over it as given.
        // `commitPatch`, the commit as written changed before it is identified (with `commitHash`, where given) and signed.
        prepare: ({ createdAt, description: what, changes, signers, metadata, preconditions, given, identifiedAsGiven = false, commitAsGiven = false, content, effective, before = head.content, commitPatch, commitHash = epoch.hash }) => {
            const after      = effective === undefined ? checkEffective(content ?? applied(before, changes, createdAt)) : (content ?? applied(before, changes, createdAt));
            const changeSet  = { roamingNetworkId: genesis['@id'], createdAt, description: { en: what }, ...(metadata === undefined ? {} : { metadata }), changes,
                                 ...(preconditions === undefined ? {} : { preconditions }),
                                 beforeETags: eTagsOf(before).slice(0, 2), afterETags: eTagsOf(after).slice(0, 2) };
            const identified = identifiedAsGiven ? given(changeSet) : changeSet;
            const changeSetId = changeSetIdOf(identified);
            const signedAs   = { '@id': changeSetId, ...identified };
            const signed     = { '@id': changeSetId, ...changeSet };
            const written0   = { roamingNetworkId: genesis['@id'], revision: head.commit.revision + 1, eTags: eTagsOf(after, effective ?? after), ...(epoch.number > 1 ? { epoch: epoch.number } : {}),
                                 parentIds: [ head.commit['@id'] ],
                                 changeSet: { ...signed, signatures: signers.map(key => ({ algorithm: key.algorithm, keyId: key.id, value: key.sign(changeSetSignatureInput(signedAs, { algorithm: key.algorithm, keyId: key.id })) })) } };
            const commit     = commitPatch === undefined ? written0 : commitPatch(copyOf(written0));
            if (commitPatch !== undefined && canonical(commit) === canonical(written0))
                fail(`${id}: the commit of '${what}' is patched to what it is`);
            if (commitAsGiven) {
                const ofGiven = { ...commit, changeSet: { ...given(without(commit.changeSet, '@id', 'signatures')), '@id': changeSetId, signatures: commit.changeSet.signatures } };
                if (canonical(ofGiven.changeSet) === canonical(commit.changeSet))
                    fail(`${id}: the change set '${what}' is given as written`);
                return { commit: signCommit({ '@id': commitIdOf(ofGiven, epoch.hash), ...ofGiven }, [ { key: leader.key } ], createdAt), content: after };
            }
            const written    = signCommit({ '@id': commitIdOf(commit, commitHash), ...commit }, [ { key: leader.key } ], createdAt);
            if (given === undefined)
                return { commit: written, content: after };
            const asGiven    = { ...given(without(written.changeSet, '@id', 'signatures')), '@id': written.changeSet['@id'], signatures: written.changeSet.signatures };
            if (canonical(asGiven) === canonical(written.changeSet))
                fail(`${id}: the change set '${what}' is given as written`);
            return { commit: { ...written, changeSet: asGiven }, content: after };
        },

        /** A prepared commit signed anew, by the given signers ({ key, role, signer }): the same commit, other signatures. */
        resign: (prepared, signers) =>
            ({ ...prepared, commit: signCommit(without(prepared.commit, 'signatures'), signers, prepared.commit.changeSet.createdAt) }),

        /** Keeps a document of the history under its name, e.g. a snapshot another server gives of it. */
        keepDocument: (name, document) => {
            const value = text(document);
            if (documents[name] !== undefined && documents[name] !== value)
                fail(`${id}: another document ${name} is there already`);
            documents[name] = value;
            return name;
        },

        /** Keeps a commit or a checkpoint of the history under its name, e.g. one to be refused or the control of one. */
        keep: (name, prepared) => history.keepDocument(name, prepared.commit ?? prepared),

        /** Takes a commit: its step follows, and it is the head. */
        take: (name, prepared) => {
            history.keep(name, prepared);
            steps.push({ op: 'append', document: name });
            head = { content: prepared.content, commit: prepared.commit, versions: [ ...head.versions, prepared ], checkpoints: head.checkpoints };
            return prepared;
        },

        /**
         * The next checkpoint of the head (10.1): its commits those since the commit of the one before, every one of the
         * epoch for the first; the first of a later epoch names the final one of the epoch before (11.3). That one as given,
         * previousAs, identifies it and is signed with it if identifiedAsGiven, else as written: { epoch, checkpointId, eTags }.
         */
        // `patch`, the content changed before it is identified and signed: the checkpoint as a server making it so would.
        // `givenAs`, the checkpoint given otherwise than written, e.g. its profiles out of order: identified and signed as
        // written, as WWCP_POI3 writes it again, or as given if identifiedAsGiven.
        // `priceStatements`, the price statements it names (12.3): the tree of their digests in the ordinal order of their
        // entity types and identifications, then of their sequences, of the identification hash of the epoch.
        // `statusStatements`, the status statements it names (12.6): likewise, then of their digests.
        checkpoint: ({ createdAt, signers, final, next, commitId = head.commit['@id'], previousAs, identifiedAsGiven = false, patch, givenAs, priceStatements, statusStatements }) => {
            const latest   = head.checkpoints.at(-1);
            const all      = head.versions.map(version => version.commit);
            const until    = all.findIndex(commit => commit['@id'] === commitId);
            const from     = latest === undefined ? 0 : all.findIndex(commit => commit['@id'] === latest.commitId) + 1;
            const commits  = latest !== undefined && from > until ? [ all[until] ] : all.slice(from, until + 1);
            const commit   = all[until];
            const content  = { roamingNetworkId: genesis['@id'], epoch: epoch.number, sequence: latest === undefined ? 0 : latest.sequence + 1,
                               ...(latest === undefined ? {} : { previousId: latest['@id'] }), commitId, revision: commit.revision, eTags: commit.eTags,
                               commits: { '@merkleRoot': mth(hashOf(epoch.hash), commits.map(commitLeafOf)).toString('hex'), '@size': commits.length },
                               ...(priceStatements === undefined ? {} : { priceStatements: { '@merkleRoot': mth(hashOf(epoch.hash), inStatementOrder(priceStatements).map(statement => Buffer.from(statementDigestOf(statement), 'hex'))).toString('hex'),
                                                                                             '@size': priceStatements.length } }),
                               ...(statusStatements === undefined ? {} : { statusStatements: { '@merkleRoot': mth(hashOf(epoch.hash), inStatusOrder(statusStatements).map(statement => Buffer.from(statementDigestOf(statement), 'hex'))).toString('hex'),
                                                                                               '@size': statusStatements.length } }),
                               createdAt, ...(final ? { final: true, next } : {}),
                               ...(latest === undefined && epoch.previous !== undefined ? { previous: epoch.previous } : {}) };
            if (previousAs !== undefined && content.previous === undefined)
                fail(`${id}: only the first checkpoint of a later epoch names the epoch before`);
            const givenAt    = previousAs === undefined ? content : { ...content, previous: previousAs };
            const given0     = givenAs === undefined ? givenAt : givenAs(copyOf(givenAt));
            if (givenAs !== undefined && canonical(given0) === canonical(givenAt))
                fail(`${id}: a checkpoint given as written`);
            const given      = patch === undefined ? given0 : patch(copyOf(given0));
            if (patch !== undefined && canonical(given) === canonical(given0))
                fail(`${id}: a checkpoint patched to what it is`);
            const over       = identifiedAsGiven || patch !== undefined ? given : content;
            const checkpointId = checkpointIdOf(over, epoch.hash);
            return { '@id': checkpointId, ...given, signatures: signedInRole(CONTEXTS.checkpointSignature, 'checkpoint', checkpointAsSigned({ '@id': checkpointId, ...over }), signers, createdAt) };
        },

        /** Takes a checkpoint, with the price and status statements it names given along with it, kept under their names, if any. */
        takeCheckpoint: (name, checkpoint, { priceStatements, statusStatements } = {}) => {
            history.keep(name, checkpoint);
            steps.push({ op: 'takeCheckpoint', document: name, ...(priceStatements === undefined ? {} : { priceStatements }),
                                                               ...(statusStatements === undefined ? {} : { statusStatements }) });
            head = { ...head, checkpoints: [ ...head.checkpoints, checkpoint ] };
            return checkpoint;
        },

        /** Starts the epoch the final checkpoint names (11.3): its genesis has the version of that checkpoint, revision 0. */
        nextEpoch: () => {
            const final = head.checkpoints.at(-1);
            if (final?.final !== true)
                fail(`${id}: no final checkpoint to start the next epoch from`);
            epoch = { number: final.next.epoch, hash: final.next.profiles.identificationHash, profiles: final.next.profiles,
                      previous: { epoch: final.epoch, checkpointId: final['@id'], eTags: final.eTags } };
            const commit = genesisCommit(head.content, { epoch: epoch.number, profiles: epoch.profiles });
            anchor(`${id}: the ETags of the genesis of the epoch ${epoch.number}`, JSON.stringify(commit.eTags), JSON.stringify(final.eTags));
            steps.push({ op: 'startNextEpoch', genesisCommitId: commit['@id'] });
            head = { content: head.content, commit, versions: [ { commit, content: head.content } ], checkpoints: [] };
            return commit;
        },

    };

    return history;

}


// ---- The histories and what they take and refuse --------------------------------------------------------------------

function signedHistories() {

    const S = (text, what) => quoted(SPEC, text, what);

    const inOrder    = (keys) => [ ...keys ].sort((left, right) => left.id < right.id ? -1 : 1).map(key => key.json);
    const NOT_AFTER   = '2027-10-17T00:00:00.000Z';

    // ---- The roaming network operator DE*RNO: the identity keys of Alpha and Beta of section 6, their signing keys for
    //      the party (that of Alpha the attestation key of section 6), and for certificates and tariffs alone.
    const alphaIdentity      = keyOf('Ed25519', S('303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f', 'the seed of the identity key of Alpha'), { holder: 'Alpha' });
    const betaIdentity       = keyOf('Ed25519', S('707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f', 'the seed of the identity key of Beta'),  { holder: 'Beta' });
    const rnoSigning         = (name, holder, usages, seed = seedOf(name)) => keyOf('Ed25519', seed, { notAfter: NOT_AFTER, holder, usages });
    const alphaParty         = rnoSigning('Alpha, party',        'Alpha', [ 'party' ], S('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'the seed of the signing key of Alpha'));
    const betaParty          = rnoSigning('Beta, party',         'Beta',  [ 'party' ]);

    anchor('the identity key of Alpha', alphaIdentity.id, S('1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802', 'its @id'));
    anchor('the signing key of Alpha',  alphaParty.id,    S('ea671729aa29c6140b5129b8d59e13fd9fbd4b96e37b3c5185fb11c3eeeac554', 'its @id'));

    const T0 = '2026-10-18T08:00:00.000Z';

    const certificateOf = (signing, certifier) => {
        const fields = { roamingNetworkOperatorId: 'DE*RNO', signingKey: signing.json, signedAt: T0, algorithm: certifier.algorithm, keyId: certifier.id };
        return { ...fields, value: certifier.sign(certificateSignatureInput(fields)) };
    };

    const rnoOf = (signingKeys) => {
        const statement = { roamingNetworkId: 'rn1', roamingNetworkOperatorId: 'DE*RNO', identityKeys: inOrder([ alphaIdentity, betaIdentity ]), minConsensus: 2,
                            signedAt: T0, validUntil: '2026-11-17T08:00:00.000Z' };
        return {
            '@id':                   'DE*RNO',
            name:                    { en: 'Roaming Network Operator' },
            minConsensus:            2,
            keyStatement:            { ...statement, signatures: [ alphaIdentity, betaIdentity ].map(key => ({ algorithm: key.algorithm, keyId: key.id, value: key.sign(keyStatementSignatureInput(statement, { algorithm: key.algorithm, keyId: key.id })) })) },
            signingKeyCertificates:  signingKeys.map(([ signing, certifier ]) => certificateOf(signing, certifier))
                                                .sort((left, right) => left.signingKey['@id'] < right.signingKey['@id'] ? -1 : left.signingKey['@id'] > right.signingKey['@id'] ? 1 : left.keyId < right.keyId ? -1 : 1),
            identityKeys:            inOrder([ alphaIdentity, betaIdentity ]),
            created:                 T0,
            lastChange:              T0,
        };
    };

    const networkOf = (operator) => ({ '@context': CONTEXT + 'v1', '@id': 'rn1', name: { en: 'Example' }, operator, created: T0, lastChange: T0 });

    const leader = { key: alphaParty, signer: 'DE*RNO' };

    const histories = [];
    const replays   = [];

    /** A replay of a history: its steps, the last one taken or refused; a refused one with its control, taken in its place. */
    const replay = (id, history, expected, description, basis, { steps, control, reason, ...more }) => {
        if (expected === 'refused' && control === undefined)
            fail(`${id}: a refusal without its control`);
        replays.push({ id, description, basis, history: history.id, commitAndCheckpointSignatures: 'unchecked', expected, steps,
                       ...(control === undefined ? {} : { control }), ...(reason === undefined ? {} : { reason }), ...more });
    };

    /** The replays of a history at its head: one taking it, one taking a document after it, one refusing a document after it. */
    const replaysOf = (history) => ({
        accepted:  (id, description, basis, more = {}) =>
                       replay(id, history, 'accepted', description, basis, { steps: history.steps(history.expectHead()), ...more }),
        then:      (id, description, basis, document, prepared, more = {}) =>
                       replay(id, history, 'accepted', description, basis, { steps: history.steps({ op: 'append', document: history.keep(document, prepared) }, expectHeadOf(history, prepared)), ...more }),
        refused:   (id, description, basis, document, prepared, control, { op = 'append', ...more } = {}) =>
                       replay(id, history, 'refused', description, basis, { steps: history.steps({ op, document: history.keep(document, prepared) }), control, ...more }),
    });

    const expectHeadOf = (history, prepared) => ({ op: 'expectHead', epoch: history.epoch.number, revision: prepared.commit.revision, commitId: prepared.commit['@id'],
                                                   eTags: prepared.commit.eTags.map(eTag => etagText(eTag, history.id)) });

    const B = (section) => `${SPEC}, ${section}`;

    // ---- Changes (4), each with the old value it finds where one is given.

    const parentOf  = (parent) => parent === undefined ? {} : { parentEntityType: parent[0], parentEntityId: parent[1] };
    const add       = (entityType, newValue, parent)                                  => ({ kind: 'Add',            entityType, entityId: newValue['@id'], ...parentOf(parent), newValue });
    const update    = (entityType, entityId, propertyName, oldValue, newValue, parent) => ({ kind: 'UpdateProperty', entityType, entityId, ...parentOf(parent), propertyName, ...(oldValue === undefined ? {} : { oldValue }), newValue });
    const unset     = (entityType, entityId, propertyName, oldValue, parent)           => ({ kind: 'RemoveProperty', entityType, entityId, ...parentOf(parent), propertyName, oldValue });
    const remove    = (entityType, entityId, oldValue, parent)                         => ({ kind: 'Remove',         entityType, entityId, ...parentOf(parent), oldValue });

    /** What a change finds in the head of a history: the entity, or its property (JSON null where it is absent). */
    const found = (history, entityType, entityId, propertyName, parent) => {
        const place = placeOf(history.head.content, { kind: 'UpdateProperty', entityType, entityId, ...parentOf(parent) });
        const value = place.entity ?? fail(`${history.id}: no ${entityType} ${entityId} in the head`);
        return copyOf(propertyName === undefined ? value : value[propertyName] ?? null);
    };

    /** An object without its properties given as undefined: what a variant leaves out. */
    const defined = (object) => Object.fromEntries(Object.entries(object).filter(([ , value ]) => value !== undefined));

    const minute = (n) => new Date(Date.parse(T0) + n * 60_000).toISOString();

    const party = (id, name, identity, signing, more = {}) => ({ '@id': id, name, ...more, signingKeys: inOrder(signing), identityKeys: inOrder(identity) });


    // =================================================================================================================
    //  history-parties: the parties of rn1, what they add and who signs it (4, 4.1)
    // =================================================================================================================

    const alphaCertificates  = rnoSigning('Alpha, certificates', 'Alpha', [ 'certificates' ]);
    const betaCertificates   = rnoSigning('Beta, certificates',  'Beta',  [ 'certificates' ]);
    const alphaTariffs       = rnoSigning('Alpha, tariffs',      'Alpha', [ 'tariffs' ]);
    const betaTariffs        = rnoSigning('Beta, tariffs',       'Beta',  [ 'tariffs' ]);

    const parties = generatedHistory('history-parties',
                                     'The roaming network rn1 of DE*RNO, the quorum of Alpha and Beta with signing keys for the party, for certificates and for tariffs alone; the parties it adds, among them a conformity assessment body and a grid operator without keys, and what they add.',
                                     networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ], [ alphaCertificates, alphaIdentity ], [ betaCertificates, betaIdentity ],
                                                       [ alphaTariffs, alphaIdentity ], [ betaTariffs, betaIdentity ] ])),
                                     leader);
    histories.push(parties);

    const P = replaysOf(parties);

    // The parties, each with its keys: a charging station operator and an e-mobility provider of the same prefix, two
    // charging station manufacturers, an energy meter and a transparency software manufacturer, a conformity assessment
    // body; and a conformity assessment body and a grid operator without keys.
    const gefIdentity        = keyOf('Ed25519', seedOf('DE*GEF, identity'));
    const gefInfrastructure  = keyOf('Ed25519', seedOf('DE*GEF, infrastructure'),    { notAfter: NOT_AFTER, usages: [ 'infrastructure' ] });
    const gefExpiring        = keyOf('Ed25519', seedOf('DE*GEF, expiring'),          { notAfter: minute(7.5), usages: [ 'infrastructure' ] });
    const gefParty           = keyOf('Ed25519', seedOf('DE*GEF, party'),             { notAfter: NOT_AFTER, usages: [ 'party' ] });
    const gefRenewed         = keyOf('Ed25519', seedOf('DE*GEF, infrastructure 2'),  { notAfter: NOT_AFTER, usages: [ 'infrastructure' ] });
    const empIdentity        = keyOf('Ed25519', seedOf('DE-GEF, identity'));
    const empSigning         = keyOf('Ed25519', seedOf('DE-GEF, signing'),           { notAfter: NOT_AFTER });
    const gdIdentity         = keyOf('Ed448',   seedOf('GraphDefined, identity', 57));
    const gdModels           = keyOf('Ed448',   seedOf('GraphDefined, models', 57),  { notAfter: NOT_AFTER, usages: [ 'models' ] });
    const wzIdentity         = keyOf('Ed25519', seedOf('Winzerla, identity'));
    const wzModels           = keyOf('Ed25519', seedOf('Winzerla, models'),          { notAfter: NOT_AFTER, usages: [ 'models' ] });
    const kdmIdentity        = keyOf('Ed25519', seedOf('KERNBERG, identity'));
    const kdmModels          = keyOf('Ed25519', seedOf('KERNBERG, models'),          { notAfter: NOT_AFTER, usages: [ 'models' ] });
    const ptbIdentity        = keyOf('ES256',   seedOf('PTB, identity'));
    const ptbCertificates    = keyOf('ES256',   seedOf('PTB, certificates'),         { notAfter: NOT_AFTER, usages: [ 'certificates' ] });
    const bsiIdentity        = keyOf('Ed25519', seedOf('BSI, identity'));
    const bsiCertificates    = keyOf('Ed25519', seedOf('BSI, certificates'),         { notAfter: NOT_AFTER, usages: [ 'certificates' ] });
    const occIdentity        = keyOf('Ed25519', seedOf('OpenChargingCloud, identity'));
    const occSoftware        = keyOf('Ed25519', seedOf('OpenChargingCloud, software'), { notAfter: NOT_AFTER, usages: [ 'software' ] });

    parties.take('commit-1', parties.prepare({
        createdAt:    minute(1),
        description:  'DE*GEF and DE-GEF, GraphDefined, Winzerla and KERNBERG, OpenChargingCloud, the PTB, and the BSI and DE*NET without keys',
        changes:      [ add('ChargingStationOperator',     party('DE*GEF',       { en: 'GraphDefined Charging Solutions' }, [ gefIdentity ], [ gefInfrastructure, gefExpiring, gefParty ])),
                        add('EMobilityProvider',           party('DE-GEF',       { en: 'GraphDefined Mobility' },           [ empIdentity ], [ empSigning ])),
                        add('ChargingStationManufacturer', party('GraphDefined', { en: 'GraphDefined Charging Stations' },  [ gdIdentity ],  [ gdModels ])),
                        add('ChargingStationManufacturer', party('Winzerla',     { en: 'Winzerla Ladetechnik' },            [ wzIdentity ],  [ wzModels ])),
                        add('EnergyMeterManufacturer',     party('KERNBERG',     { en: 'Kernberg DC Metering' },            [ kdmIdentity ], [ kdmModels ])),
                        add('ConformityAssessmentBody',    party('PTB',          { de: 'Physikalisch-Technische Bundesanstalt' }, [ ptbIdentity ], [ ptbCertificates ], { notifiedFor: [ 'MID' ] })),
                        add('TransparencySoftwareManufacturer', party('OpenChargingCloud', { en: 'Open Charging Cloud' },    [ occIdentity ], [ occSoftware ])),
                        add('ConformityAssessmentBody',    { '@id': 'BSI', name: { de: 'Bundesamt für Sicherheit in der Informationstechnik' }, notifiedFor: [ 'CRA' ] }),
                        add('GridOperator',                { '@id': 'DE*NET', name: { de: 'Netze Jena' } }) ],
        signers:      [ alphaParty, betaParty, gefIdentity, empIdentity, gdIdentity, wzIdentity, kdmIdentity, ptbIdentity, occIdentity ],
    }));

    P.accepted('parties-added', 'The roaming network operator adds ten parties, a conformity assessment body and a grid operator without keys among them, signed by two holders of its quorum and, proving their possession, by each new identity key.', B('4.1'));

    // ---- The models of the manufacturers, each in the hardware revisions and firmware versions it has (csharp-review 16).
    const commit2 = (release = {}) => parties.prepare({
        createdAt:    minute(2),
        description:  'The models of GraphDefined, Winzerla and KERNBERG, and Chargy 1.5.0 of OpenChargingCloud',
        changes:      [ add('ChargingStationModel', { '@id': 'GD-DC300', name: { en: 'GraphDefined DC 300' }, hardwareRevisions: [ '1.0', '1.1' ], firmwareVersions: [ '2.4.0', '2.5.0' ], maxPower: 300000 }, [ 'ChargingStationManufacturer', 'GraphDefined' ]),
                        add('ChargingStationModel', { '@id': 'W-AC11',   name: { en: 'Winzerla AC 11' },      hardwareRevisions: [ 'A' ],          firmwareVersions: [ '1.0' ],            maxPower: 11000 },  [ 'ChargingStationManufacturer', 'Winzerla' ]),
                        add('ChargingStationModel', { '@id': 'W-AC22',   name: { en: 'Winzerla AC 22' },      hardwareRevisions: [ 'A' ],          firmwareVersions: [ '1.0' ],            maxPower: 22000 },  [ 'ChargingStationManufacturer', 'Winzerla' ]),
                        add('EnergyMeterModel',     { '@id': 'KDM-500',  name: { en: 'Kernberg DC meter 500 A' }, hardwareRevisions: [ '2.1' ],   firmwareVersions: [ '3.2', '3.3' ],     maxCurrent: 500 },  [ 'EnergyMeterManufacturer', 'KERNBERG' ]),
                        add('TransparencySoftware', { '@id': 'OpenChargingCloud:chargy-1.5.0', ...release, name: { en: 'Chargy Transparency Software' }, version: '1.5.0',
                                                      openSourceLicenses: [ { '@id': 'AGPL-3.0', description: { en: 'GNU Affero General Public License version 3' }, URLs: [ 'https://www.gnu.org/licenses/agpl-3.0.html' ] } ] },
                                                    [ 'TransparencySoftwareManufacturer', 'OpenChargingCloud' ]) ],
        signers:      [ gdModels, wzModels, kdmModels, occSoftware ],
    });

    // A release is identified under its manufacturer, a certificate under the body issuing it: its owner's identification,
    // a colon and a name of its own without one, the prefix compared without case (POI3-ISSUES.md S36). WWCP_POI3 refuses
    // a change set holding one identified otherwise since `045e180`.
    const S36B     = B('4.1, How releases and certificates are identified');
    const notUnder = (kind, id, owner) => kind === 'release'
                         ? `The transparency software release '${id}' of the manufacturer '${owner}' is not identified as one of it: by '${owner}:' and a name without a colon!`
                         : `The certificate '${id}' of the conformity assessment body '${owner}' is not identified as one of it: by '${owner}:' and a name without a colon!`;
    const commit2Taken = commit2();
    parties.keep('commit-2', commit2Taken);
    P.refused('release-not-under-its-manufacturer', 'OpenChargingCloud adds its release identified without it: chargy-1.5.0.', S36B,
              'commit-2-release-alone', commit2({ '@id': 'chargy-1.5.0' }), 'commit-2',
              { reason: notUnder('release', 'chargy-1.5.0', 'OpenChargingCloud') });
    P.refused('release-under-another-manufacturer', 'OpenChargingCloud adds its release identified under GraphDefined: GraphDefined:chargy-1.5.0, which the meters, stations and certificates of GraphDefined would name.', S36B,
              'commit-2-release-of-another', commit2({ '@id': 'GraphDefined:chargy-1.5.0' }), 'commit-2',
              { reason: notUnder('release', 'GraphDefined:chargy-1.5.0', 'OpenChargingCloud') });
    P.then('release-under-its-manufacturer-in-another-case', 'OpenChargingCloud adds its release identified under it in lowercase, openchargingcloud:chargy-1.5.0: the prefix is compared without case.', S36B,
           'commit-2-release-lowercase', commit2({ '@id': 'openchargingcloud:chargy-1.5.0' }));
    parties.take('commit-2', commit2Taken);

    // ---- Certificates of the PTB: one of a model of charging stations, naming the meter it was issued with, one of a
    //      model of energy meters, each for hardware revisions and firmware versions of its model (csharp-review 16, 17).
    const certificateOfPTB = { '@id': 'PTB:2026-0042', legislation: 'MID', chargingStationManufacturerId: 'GraphDefined', chargingStationModel: 'GD-DC300', hardwareRevisions: [ '1.0' ], firmwareVersions: [ '2.5.0' ],
                               energyMeters: [ { manufacturerId: 'KERNBERG', modelId: 'KDM-500', hardwareRevisions: [ '2.1' ], firmwareVersions: [ '3.2' ] } ],
                               verifiedTransparencySoftwareIds: [ 'OpenChargingCloud:chargy-1.5.0' ], compatibleTransparencySoftwareIds: [], notBefore: minute(3), notAfter: '2036-10-18T08:03:00.000Z' };
    const meterCertificate = { '@id': 'PTB:2026-0017', legislation: 'MID', energyMeterManufacturerId: 'KERNBERG', energyMeterModel: 'KDM-500', hardwareRevisions: [ '2.1' ], firmwareVersions: [ '3.2' ],
                               verifiedTransparencySoftwareIds: [ 'OpenChargingCloud:chargy-1.5.0' ], compatibleTransparencySoftwareIds: [], notBefore: minute(3), notAfter: '2036-10-18T08:03:00.000Z' };

    parties.take('commit-3', parties.prepare({
        createdAt:    minute(3),
        description:  'PTB:2026-0042 for the GD-DC300 with the KDM-500, PTB:2026-0017 for the KDM-500',
        changes:      [ add('ConformityCertificate', certificateOfPTB, [ 'ConformityAssessmentBody', 'PTB' ]), add('ConformityCertificate', meterCertificate, [ 'ConformityAssessmentBody', 'PTB' ]) ],
        signers:      [ ptbCertificates ],
    }));

    P.accepted('parties-models-and-certificates', 'The manufacturers add their models in the hardware revisions and firmware versions they have, the PTB a certificate of a model of charging stations naming the meter it was issued with, and one of a model of energy meters.', `${B('4.1')}; csharp-review 16, 17`);

    // ---- A charging pool of DE*GEF: a station of the GD-DC300 naming its certificate, its meter its own; a station of
    //      Winzerla; an EVSE group.
    const meter   = (more = {}) => defined({ '@id': 'DE*GEF*M1*1', manufacturerId: 'KERNBERG', modelId: 'KDM-500', hardwareRevision: '2.1', firmwareVersion: '3.2', certificateIds: [ 'PTB:2026-0017' ], created: minute(4), lastChange: minute(4), ...more });
    const station = (more = {}, meterMore = {}) => defined({ '@id': 'DE*GEF*S1', manufacturerId: 'GraphDefined', modelId: 'GD-DC300', hardwareRevision: '1.0', firmwareVersion: '2.5.0', certificateIds: [ 'PTB:2026-0042' ],
                                                             EVSEs: [ { '@id': 'DE*GEF*E1*1', maxPower: 150000, energyMeter: meter(meterMore), created: minute(4), lastChange: minute(4) } ], created: minute(4), lastChange: minute(4), ...more });
    const winzerla = { '@id': 'DE*GEF*S2', manufacturerId: 'Winzerla', modelId: 'W-AC22', hardwareRevision: 'A', firmwareVersion: '1.0',
                       EVSEs: [ { '@id': 'DE*GEF*E2*1', maxPower: 22000, created: minute(4), lastChange: minute(4) } ], created: minute(4), lastChange: minute(4) };
    const pool    = (stationMore, meterMore) => ({ '@id': 'DE*GEF*P1', name: { en: 'Jena Paradies' }, chargingStations: [ station(stationMore, meterMore), winzerla ] });
    const poolOf  = (name, stationMore, meterMore) => parties.prepare({
        createdAt:    minute(4),
        description:  name,
        changes:      [ add('ChargingPool', pool(stationMore, meterMore)), add('EVSEGroup', { '@id': 'DE*GEF*EG_HW', name: { en: 'Highway' }, EVSEIds: [ 'DE*GEF*E1*1' ] }) ],
        signers:      [ gefInfrastructure ],
    });

    const commit4 = poolOf('Jena Paradies, a station of the GD-DC300 and one of Winzerla; the EVSE group Highway');
    parties.keep('commit-4', commit4);

    // What the version names, it holds (4.1): models, hardware revisions and firmware versions of the models, certificates
    // of their kind and model. WWCP_POI.TS checks the references a version holds since `813e1d7`; it left them to WWCP_POI
    // before.
    P.refused('station-firmware-of-no-model', 'A charging station naming a firmware version its model does not have.', `${B('4.1')}; csharp-review 16`,
              'commit-4-firmware', poolOf('A station of the GD-DC300 in the firmware 2.6.0', { firmwareVersion: '2.6.0' }), 'commit-4',
              { reason: "is no firmware version of its model 'GD-DC300'" });
    P.refused('station-revision-not-certified', 'A charging station of a hardware revision of its model the certificate it names does not cover.', `${B('4.1')}; csharp-review 16`,
              'commit-4-revision', poolOf('A station of the GD-DC300 in the hardware revision 1.1', { hardwareRevision: '1.1' }), 'commit-4',
              { reason: "does not cover its hardware revision '1.1'" });
    P.refused('station-certificate-of-a-meter', 'A charging station naming the certificate of a model of energy meters.', `${B('4.1')}; csharp-review 17`,
              'commit-4-station-certificate', poolOf('A station naming PTB:2026-0017', { certificateIds: [ 'PTB:2026-0017' ] }), 'commit-4',
              { reason: 'not for a model of charging stations' });
    P.refused('meter-certificate-of-a-station', 'An energy meter naming the certificate of a model of charging stations.', `${B('4.1')}; csharp-review 17`,
              'commit-4-meter-certificate', poolOf('A meter naming PTB:2026-0042', {}, { certificateIds: [ 'PTB:2026-0042' ] }), 'commit-4',
              { reason: 'not for a model of energy meters' });
    P.refused('meter-not-of-the-certificate', 'An energy meter in a firmware version of its model, in a charging station whose certificate names its meters in another one.', `${B('4.1')}; csharp-review 17`,
              'commit-4-meter-firmware', poolOf('A meter in the firmware 3.3', {}, { firmwareVersion: '3.3', certificateIds: undefined }), 'commit-4-meter-firmware-control',
              { reason: "is none of the energy meters the certificate 'PTB:2026-0042' was issued with" });
    parties.keep('commit-4-meter-firmware-control', poolOf('A meter in the firmware 3.2, naming no certificate', {}, { certificateIds: undefined }));

    parties.take('commit-4', commit4);
    P.accepted('parties-station-and-meter', 'A charging station names its model, hardware revision, firmware version and certificate, its energy meter those of its own.', `${B('4.1')}; csharp-review 16, 17`);

    // ---- The roaming network operator states a certificate in place of a body without signing keys (csharp-review 13, 15).
    const certificateOfBSI = (more = {}) => defined({ '@id': 'BSI:2026-0001', chargingStationManufacturerId: 'GraphDefined', chargingStationModel: 'GD-DC300', hardwareRevisions: [ '1.0' ], firmwareVersions: [ '2.5.0' ],
                                                      verifiedTransparencySoftwareIds: [ 'OpenChargingCloud:chargy-1.5.0' ], compatibleTransparencySoftwareIds: [], notBefore: minute(5), notAfter: '2031-10-18T08:05:00.000Z',
                                                      statedBy: 'roamingNetworkOperator', ...more });
    const certificateBy = (signers, more) => parties.prepare({
        createdAt:    minute(5),
        description:  'BSI:2026-0001, stated by the roaming network operator in place of the BSI',
        changes:      [ add('ConformityCertificate', certificateOfBSI(more), [ 'ConformityAssessmentBody', 'BSI' ]) ],
        signers,
    });

    const commit5 = certificateBy([ alphaParty, betaParty ]);
    parties.keep('commit-5', commit5);

    P.then('certificates-of-two-bodies-numbered-alike', 'The roaming network operator adds the certificate BSI:2026-0042 of the BSI in its place, numbered as PTB:2026-0042 of the PTB: two bodies numbering their certificates alike both have them.', S36B,
           'commit-5-numbered-alike', certificateBy([ alphaParty, betaParty ], { '@id': 'BSI:2026-0042' }));
    P.then('rno-states-certificate-with-keys-for-certificates', 'The roaming network operator adds a certificate of a body without signing keys in its place, signed by two holders with signing keys certified for certificates alone.', `${B('4.1')}; csharp-review 13`,
           'commit-5-certificates', certificateBy([ alphaCertificates, betaCertificates ]));
    P.refused('rno-states-certificate-with-keys-for-tariffs', 'The roaming network operator adds a certificate of a body without signing keys in its place, signed by two holders with signing keys certified for tariffs alone: a key of the roaming network operator signs in place of a party what it may sign, or the party.', `${B('4.1')}; csharp-review 13`,
              'commit-5-tariffs', certificateBy([ alphaTariffs, betaTariffs ]), 'commit-5', { reason: "Change 0: Add of the ConformityCertificate 'BSI:2026-0001' needs" });
    P.refused('rno-states-certificate-one-holder', 'The roaming network operator adds a certificate of a body without signing keys in its place, signed by one holder of its quorum of two.', `${B('4.1')}; csharp-review 13`,
              'commit-5-one-holder', certificateBy([ alphaParty ]), 'commit-5', { reason: "Change 0: Add of the ConformityCertificate 'BSI:2026-0001' needs" });
    P.refused('rno-states-certificate-unsaid', 'The roaming network operator adds a certificate of a body without signing keys in its place, without saying so in its statedBy.', `${B('4.1, Who states a certificate')}; csharp-review 15`,
              'commit-5-unsaid', certificateBy([ alphaParty, betaParty ], { statedBy: undefined }), 'commit-5',
              { reason: "The certificate 'BSI:2026-0001' of the conformity assessment body 'BSI' without signing keys is stated by the roaming network operator in its place: its statedBy is 'roamingNetworkOperator'!" });

    P.refused('rno-states-certificate-stated-by-the-body', 'The roaming network operator adds two certificates of a body without signing keys in its place, the second one naming the body in its statedBy: refused at that change, the second.', `${B('4.1, Who states a certificate')}; WWCP_POI.TS 2baa94b`,
              'commit-5-stated-by-the-body', parties.prepare({
                  createdAt:    minute(5),
                  description:  'BSI:2026-0001, stated by the roaming network operator, and BSI:2026-0002, naming the BSI in its statedBy',
                  changes:      [ add('ConformityCertificate', certificateOfBSI(),                                         [ 'ConformityAssessmentBody', 'BSI' ]),
                                  add('ConformityCertificate', certificateOfBSI({ '@id': 'BSI:2026-0002', statedBy: 'BSI' }), [ 'ConformityAssessmentBody', 'BSI' ]) ],
                  signers:      [ alphaParty, betaParty ],
              }), 'commit-5',
              { reason: "Change 1: The certificate 'BSI:2026-0002' is stated by its conformity assessment body, or by the roaming network operator in its place, 'roamingNetworkOperator', not by 'BSI'!" });

    parties.take('commit-5', commit5);
    P.accepted('rno-states-certificate', 'The roaming network operator adds a certificate of a body without signing keys in its place, signed by two holders with signing keys for the party, and says so in its statedBy.', `${B('4.1')}; csharp-review 13, 15`);

    {
        const byPTB = (more) => parties.prepare({ createdAt: minute(5.5), description: 'PTB:2026-0099', signers: [ ptbCertificates ],
                                                  changes: [ add('ConformityCertificate', { ...meterCertificate, '@id': 'PTB:2026-0099', ...more }, [ 'ConformityAssessmentBody', 'PTB' ]) ] });
        parties.keep('commit-6-ptb', byPTB({}));
        P.refused('body-certificate-said-by-rno', 'A body with signing keys adds a certificate whose statedBy names the roaming network operator.', `${B('4.1, Who states a certificate')}; csharp-review 15`,
                  'commit-6-ptb-stated', byPTB({ statedBy: 'roamingNetworkOperator' }), 'commit-6-ptb',
                  { reason: "The certificate 'PTB:2026-0099' of the conformity assessment body 'PTB' is stated by the body itself, with its keys: it names no statedBy!" });
        P.refused('certificate-not-under-its-body', 'The PTB adds a certificate identified without it: 2026-0099, its number.', S36B,
                  'commit-6-ptb-number-alone', byPTB({ '@id': '2026-0099' }), 'commit-6-ptb',
                  { reason: notUnder('certificate', '2026-0099', 'PTB') });
        P.refused('certificate-under-another-body', 'The PTB adds a certificate identified under the BSI: BSI:2026-0099.', S36B,
                  'commit-6-ptb-of-another', byPTB({ '@id': 'BSI:2026-0099' }), 'commit-6-ptb',
                  { reason: notUnder('certificate', 'BSI:2026-0099', 'PTB') });
        P.refused('certificate-name-with-a-colon', 'The PTB adds a certificate whose name has a colon: PTB:2026:0099.', S36B,
                  'commit-6-ptb-two-colons', byPTB({ '@id': 'PTB:2026:0099' }), 'commit-6-ptb',
                  { reason: notUnder('certificate', 'PTB:2026:0099', 'PTB') });
        P.then('certificate-under-its-body-in-another-case', 'The PTB adds a certificate identified under it in lowercase, ptb:2026-0099: the prefix is compared without case.', S36B,
               'commit-6-ptb-lowercase', byPTB({ '@id': 'ptb:2026-0099' }));
    }

    // ---- The BSI gets keys, by the roaming network operator recovering them; a certificate the roaming network operator
    //      stated it changes only by stating it itself, removing its statedBy (csharp-review 15).
    parties.take('commit-6', parties.prepare({
        createdAt:    minute(6),
        description:  'The keys of the BSI',
        changes:      [ update('ConformityAssessmentBody', 'BSI', 'signingKeys',  null, inOrder([ bsiCertificates ])),
                        update('ConformityAssessmentBody', 'BSI', 'identityKeys', null, inOrder([ bsiIdentity ])) ],
        signers:      [ alphaIdentity, betaIdentity, bsiIdentity ],
    }));

    const byBSI = (changes, description) => parties.prepare({ createdAt: minute(7), description, changes, signers: [ bsiCertificates ] });
    const commit7 = byBSI([ unset('ConformityCertificate', 'BSI:2026-0001', 'statedBy', 'roamingNetworkOperator', [ 'ConformityAssessmentBody', 'BSI' ]) ], 'The BSI states BSI:2026-0001 itself');
    parties.keep('commit-7', commit7);

    P.refused('body-changes-certificate-said-by-rno', 'A body that got its signing keys since changes a certificate the roaming network operator stated in its place, its statedBy kept.', `${B('4.1, Who states a certificate')}; csharp-review 15`,
              'commit-7-kept', byBSI([ update('ConformityCertificate', 'BSI:2026-0001', 'notAfter', '2031-10-18T08:05:00.000Z', '2030-10-18T08:05:00.000Z', [ 'ConformityAssessmentBody', 'BSI' ]) ], 'The BSI shortens BSI:2026-0001'), 'commit-7',
              { reason: "The certificate 'BSI:2026-0001' of the conformity assessment body 'BSI' is stated by the body itself, with its keys: it names no statedBy!" });

    parties.take('commit-7', commit7);
    P.accepted('body-states-certificate-itself', 'A body that got its signing keys since states a certificate the roaming network operator stated in its place itself, removing its statedBy.', `${B('4.1, Who states a certificate')}; csharp-review 15`);

    // ---- An EVSE changes: the lastChange of everything embedding it changes with it (csharp-review 8); its old value is
    //      compared as canonical JSON (csharp-review 12).
    const maxPowerOf = ({ signer = gefInfrastructure, ...more } = {}) => parties.prepare({
        createdAt:    minute(8),
        description:  'DE*GEF*E1*1 at 300 kW',
        changes:      [ update('EVSE', 'DE*GEF*E1*1', 'maxPower', 'oldValue' in more ? more.oldValue : 150000, 300000) ],
        signers:      [ signer ],
        ...without(more, 'oldValue'),
    });

    const commit8 = maxPowerOf();
    parties.keep('commit-8', commit8);

    {
        // As section 4 said before WWCP_POI 8e6a1fa: the lastChange of the EVSE and of the roaming network alone.
        const content = copyOf(commit8.content);
        const gef     = byId(content.chargingStationOperators, 'DE*GEF');
        const before  = byId(parties.head.content.chargingStationOperators, 'DE*GEF');
        gef.lastChange = before.lastChange;
        gef.chargingPools[0].lastChange = before.chargingPools[0].lastChange;
        gef.chargingPools[0].chargingStations[0].lastChange = before.chargingPools[0].chargingStations[0].lastChange;
        P.refused('lastChange-of-what-embeds-it', 'An EVSE changes, the change set leading to a version in which neither its charging station nor its charging pool nor its operator changed their lastChange, as section 4 said before WWCP_POI 8e6a1fa.', `${B('4, Timestamps')}; csharp-review 8`,
                  'commit-8-lastChange', maxPowerOf({ content }), 'commit-8', { reason: 'The result does not match the change set' });
    }

    P.refused('old-value-other', 'A change whose old value is not the value it finds.', `${B('4, Old values')}; csharp-review 12`,
              'commit-8-old-value', maxPowerOf({ oldValue: 22000 }), 'commit-8', { reason: "Change 0: the property 'maxPower' of the EVSE 'DE*GEF*E1*1' is no longer the expected old value" });
    P.refused('old-value-decimal', 'A change whose old value is 150000.0 where it finds 150000: compared as canonical JSON, they are other values.', `${B('4, Old values')}; csharp-review 12`,
              'commit-8-old-value-decimal', maxPowerOf({ oldValue: { [RAW]: '150000.0' } }), 'commit-8', { reason: "Change 0: the property 'maxPower' of the EVSE 'DE*GEF*E1*1' is no longer the expected old value" });
    P.then('old-value-none', 'A change without old value, its change set not rebased: it compares nothing, the beforeETags pin the version.', `${B('4, Old values')}; csharp-review 12`,
           'commit-8-without-old-value', maxPowerOf({ oldValue: undefined }));
    P.refused('key-expired', 'A change signed by a signing key of its owner that expired before the createdAt of its change set.', `${B('4.1')}; csharp-review 3`,
              'commit-8-expired', maxPowerOf({ signer: gefExpiring }), 'commit-8',
              { reason: `Signature 0: the key '${gefExpiring.id}' of the ChargingStationOperator 'DE*GEF' is not valid at ${minute(8)}!` });
    P.refused('key-expired-besides', 'A change signed by a signing key of its owner and, besides, by one of its owner that expired before the createdAt of its change set: every signature is by a key valid at its createdAt.',
              `${B('4.1; 4.2')} (proposed for every change set, as 4.2 says of one waiting); csharp-review 3`,
              'commit-8-expired-besides', maxPowerOf({ signers: [ gefInfrastructure, gefExpiring ] }), 'commit-8',
              { reason: `Signature 1: the key '${gefExpiring.id}' of the ChargingStationOperator 'DE*GEF' is not valid at ${minute(8)}!` });
    P.then('signature-of-another-party', 'A change signed by a signing key of its owner and, besides, by a signing key of another party: every signature is by a key of a party.', B('4.1'),
           'commit-8-another-party', maxPowerOf({ signers: [ gefInfrastructure, kdmModels ] }));

    // Rebased (4): prepared for the version before the BSI stated its certificate itself, and made again for the head,
    // naming the change set it was prepared from; only its old values tell what a change set committed meanwhile changed.
    // Created at 6.5, before the head of 7, it is stamped 7 (4, Timestamps; POI3-ISSUES.md S5, WWCP_POI `12e993a`).
    {
        const rebased = (what, changes) => {
            const original = parties.prepare({ createdAt: minute(6.5), description: what, changes, signers: [], before: parties.contentAt(6) }).commit.changeSet;
            const entry    = { '@id': original['@id'], beforeETags: original.beforeETags, afterETags: original.afterETags };
            const again    = parties.prepare({ createdAt: minute(6.5), description: what, changes, signers: [ gefInfrastructure ], metadata: { rebasedFrom: [ entry ] } });
            anchor(`the rebasedFrom of '${what}'`, changeSetIdOf({ ...without(again.commit.changeSet, 'metadata'), beforeETags: entry.beforeETags, afterETags: entry.afterETags }), entry['@id']);
            return again;
        };
        const evse = { '@id': 'DE*GEF*E1*2', maxPower: 150000, created: minute(6.5), lastChange: minute(6.5) };
        P.then('rebased-with-old-values', 'A change set prepared for the version before, made again for the head and naming the one it was prepared from: its change gives the old value it finds. Created before the lastChange of the head, it is stamped with that one: no lastChange goes back (S5).', `${B('4, Rebased; Timestamps')}; csharp-review 12`,
               'commit-8-rebased', rebased('DE*GEF*E1*1 at 300 kW, rebased', [ update('EVSE', 'DE*GEF*E1*1', 'maxPower', 150000, 300000) ]));
        P.refused('rebased-without-old-value', 'A change set prepared for the version before, made again for the head and naming the one it was prepared from: its change gives no old value, so a change committed meanwhile may have been overwritten. Created before the lastChange of the head, it is stamped with that one: no lastChange goes back (S5).', `${B('4, Rebased; Timestamps')}; csharp-review 12`,
                  'commit-8-rebased-without-old-value', rebased('DE*GEF*E1*1 at 300 kW, rebased without its old value', [ update('EVSE', 'DE*GEF*E1*1', 'maxPower', undefined, 300000) ]), 'commit-8-rebased',
                  { reason: 'which was rebased, has no old value' });
        P.then('rebased-add', 'A change set prepared for the version before, made again for the head and naming the one it was prepared from: an Add gives no old value. Created before the lastChange of the head, it is stamped with that one: no lastChange goes back (S5).', `${B('4, Rebased; Timestamps')}; csharp-review 12`,
               'commit-8-rebased-add', rebased('DE*GEF*E1*2, rebased', [ add('EVSE', evse, [ 'ChargingStation', 'DE*GEF*S1' ]) ]));
    }

    parties.take('commit-8', commit8);
    P.accepted('lastChange-and-old-value', 'An EVSE changes, with its old value: its charging station, its charging pool and its operator change their lastChange with it.', `${B('4, Timestamps')}; csharp-review 8, 12`);

    // ---- What another party names is not withdrawn while it names it, also not by the roaming network operator; both
    //      change it in one change set both sign (csharp-review 18).
    const leaving = (description, changes, signers) => parties.prepare({ createdAt: minute(9), description, changes, signers });
    const station2Removed     = remove('ChargingStation', 'DE*GEF*S2', found(parties, 'ChargingStation', 'DE*GEF*S2'));
    const winzerlaRemoved     = remove('ChargingStationManufacturer', 'Winzerla', found(parties, 'ChargingStationManufacturer', 'Winzerla'));
    const modelRemoved        = (model) => remove('ChargingStationModel', model, found(parties, 'ChargingStationModel', model, undefined, [ 'ChargingStationManufacturer', 'Winzerla' ]), [ 'ChargingStationManufacturer', 'Winzerla' ]);

    const commit9 = leaving('Winzerla leaves, with the station of DE*GEF of its model', [ station2Removed, winzerlaRemoved ], [ alphaParty, betaParty, gefInfrastructure ]);
    parties.keep('commit-9', commit9);
    parties.keep('commit-9-model-control', leaving('Winzerla withdraws the W-AC11', [ modelRemoved('W-AC11') ], [ wzModels ]));

    P.refused('withdrawn-while-named-party', 'The roaming network operator removes a charging station manufacturer whose model a charging station of another party names.', `${B('4.1, What another party names')}; csharp-review 18`,
              'commit-9-named', leaving('Winzerla leaves', [ winzerlaRemoved ], [ alphaParty, betaParty ]), 'commit-9',
              { reason: "The manufacturer 'Winzerla' of the charging station 'DE*GEF*S2' is unknown in the roaming network: the change set withdraws it while it is still named" });
    P.refused('withdrawn-while-named-model', 'A charging station manufacturer withdraws a model a charging station of another party names.', `${B('4.1, What another party names')}; csharp-review 18`,
              'commit-9-model', leaving('Winzerla withdraws the W-AC22', [ modelRemoved('W-AC22') ], [ wzModels ]), 'commit-9-model-control',
              { reason: "The model 'W-AC22' of the charging station 'DE*GEF*S2' is unknown at its manufacturer 'Winzerla': the change set withdraws it while it is still named" });

    parties.take('commit-9', commit9);
    P.accepted('withdrawn-with-what-names-it', 'The roaming network operator removes a charging station manufacturer together with the charging station of another party naming its model, in one change set both sign.', `${B('4.1, What another party names')}; csharp-review 18`);

    // ---- DE*GEF renews its signing key for infrastructure: the key removed signs nothing more (csharp-review 3, in a
    //      linear history; through an older version in history-merges, 5.3). Keys are given in their order (10).
    const renewing = (keys) => parties.prepare({ createdAt: minute(10), description: 'DE*GEF renews its signing key for infrastructure', signers: [ gefParty ],
                                                 changes: [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', found(parties, 'ChargingStationOperator', 'DE*GEF', 'signingKeys'), keys) ] });
    const commit10 = renewing(inOrder([ gefRenewed, gefParty ]));
    parties.keep('commit-10', commit10);

    P.refused('new-value-keys-out-of-order', 'A change of the signing keys of a party giving them out of the order of their @ids, in which the content holds them.', `${B('2, Written forms; 4, New values')}; csharp-review 10`,
              'commit-10-out-of-order', renewing(inOrder([ gefRenewed, gefParty ]).reverse()), 'commit-10', { reason: 'is not given as the content holds it' });

    parties.take('commit-10', commit10);

    const evseChange = (signer, maxPower = 250000) => parties.prepare({ createdAt: minute(11), description: `DE*GEF*E1*1 at ${maxPower / 1000} kW`, signers: [ signer ],
                                                                        changes: [ update('EVSE', 'DE*GEF*E1*1', 'maxPower', 300000, maxPower) ] });
    parties.keep('commit-11-renewed', evseChange(gefRenewed));
    P.refused('key-removed', 'A change signed by the signing key its owner removed in the version before.', `${B('4.1')}; csharp-review 3`,
              'commit-11-removed', evseChange(gefInfrastructure), 'commit-11-renewed',
              { reason: `Signature 0: the key '${gefInfrastructure.id}' is no key of a party of the roaming network 'rn1'!` });

    // ---- What a model rates limits what names it (4.1): no EVSE above the maxPower of the model of its charging station,
    //      no model lowered below one naming it, no energy meter signing with a method its model does not name.
    P.refused('evse-above-its-model', 'An EVSE raised above the maxPower of the model of its charging station.', `${B('4.1, What a model rates')}; csharp-review 19`,
              'commit-11-above-model', evseChange(gefRenewed, 350000), 'commit-11-renewed',
              { reason: "The maximum power of the EVSE 'DE*GEF*E1*1', 350 kW, is above the one of the model 'GD-DC300' of 'GraphDefined' of its charging station 'DE*GEF*S1', 300 kW!" });

    const modelRated = (maxPower) => parties.prepare({ createdAt: minute(11), description: `The GD-DC300 at ${maxPower / 1000} kW`, signers: [ gdModels ],
                                                       changes: [ update('ChargingStationModel', 'GD-DC300', 'maxPower', 300000, maxPower, [ 'ChargingStationManufacturer', 'GraphDefined' ]) ] });
    parties.keep('commit-11-model', modelRated(350000));
    P.refused('model-below-what-names-it', 'A charging station manufacturer lowering the maxPower of its model below an EVSE of a charging station of another party naming it.', `${B('4.1, What a model rates')}; csharp-review 19`,
              'commit-11-model-lowered', modelRated(250000), 'commit-11-model',
              { reason: "The maximum power of the EVSE 'DE*GEF*E1*1', 300 kW, is above the one of the model 'GD-DC300' of 'GraphDefined' of its charging station 'DE*GEF*S1', 250 kW!" });

    const meterSigning = (signatureMethod) => parties.prepare({
        createdAt:    minute(11),
        description:  `The KDM-500 signs with OCMF; DE*GEF*E1*2 with a meter signing with ${signatureMethod}`,
        changes:      [ update('EnergyMeterModel', 'KDM-500', 'signatureMethods', null, [ 'OCMF' ], [ 'EnergyMeterManufacturer', 'KERNBERG' ]),
                        add('EVSE', { '@id': 'DE*GEF*E1*2', maxPower: 150000, energyMeter: meter({ '@id': 'DE*GEF*M1*2', signatureMethods: [ signatureMethod ], created: minute(11), lastChange: minute(11) }) },
                            [ 'ChargingStation', 'DE*GEF*S1' ]) ],
        signers:      [ kdmModels, gefRenewed ],
    });
    parties.keep('commit-11-meter', meterSigning('OCMF'));
    P.refused('meter-signing-not-as-its-model', 'An energy meter signing with a signature method its model does not name, the model naming one.', `${B('4.1, What a model rates')}; csharp-review 19`,
              'commit-11-meter-method', meterSigning('EDL40'), 'commit-11-meter',
              { reason: "The energy meter 'DE*GEF*M1*2' signs with 'EDL40', no signature method of its model 'KDM-500' of 'KERNBERG'!" });

    // ---- What a change set gives is what the content holds (csharp-review 10): an EVSE added with a JSON-LD context, or
    //      with a timestamp not to the millisecond, is refused.
    const evseAdded = (description, evse) => parties.prepare({ createdAt: minute(11), description, signers: [ gefRenewed ],
                                                               changes: [ add('EVSE', { '@id': 'DE*GEF*E1*2', maxPower: 150000, ...evse }, [ 'ChargingStation', 'DE*GEF*S1' ]) ] });
    parties.keep('commit-11-evse', evseAdded('DE*GEF*E1*2', {}));
    parties.keep('commit-11-evse-created', evseAdded('DE*GEF*E1*2, created before', { created: '2026-10-18T08:10:30.000Z' }));

    P.refused('new-value-context', 'An EVSE added naming a JSON-LD context: embedded, an object names none.', `${B('1.1; 4, New values')}; csharp-review 10`,
              'commit-11-evse-context', evseAdded('DE*GEF*E1*2, with its context', { '@context': CONTEXT + 'evse/v1' }), 'commit-11-evse', { reason: 'is not given as the content holds it' });
    P.refused('new-value-timestamp', 'An EVSE added with a timestamp not to the millisecond: the content holds it as yyyy-MM-ddTHH:mm:ss.fffZ.', `${B('2, Written forms; 4, New values')}; csharp-review 10`,
              'commit-11-evse-timestamp', evseAdded('DE*GEF*E1*2, created before', { created: '2026-10-18T08:10:30Z' }), 'commit-11-evse-created', { reason: 'is not given as the content holds it' });

    // ---- A change of a group is one of a provider's group while a provider has it, else one of the group of the operator its
    //      identification names (csharp-review 9): DE-GEF adds a group of the identification of one of DE*GEF, written as
    //      the content holds it, DE*GEF*EG_HW, renames it and removes it again; renamed after it removed it, the change is
    //      one of the operator's group, which the provider does not own. WWCP_POI.TS applies a change of a provider's group
    //      since `1946013`, none before.
    const providerGroup = (description, ...changes) => parties.prepare({ createdAt: minute(12), description, changes, signers: [ empSigning ] });
    const groupAdded    = add('EVSEGroup', { '@id': 'DE*GEF*EG_HW', name: { en: 'Highway' }, EVSEIds: [ 'DE*GEF*E1*1' ] }, [ 'EMobilityProvider', 'DE-GEF' ]);
    const groupRenamed  = update('EVSEGroup', 'DE*GEF*EG_HW', 'name', { en: 'Highway' }, { en: 'Autobahn' });
    const groupRemoved  = (name) => remove('EVSEGroup', 'DE*GEF*EG_HW', { ...groupAdded.newValue, name, created: minute(12), lastChange: minute(12) });

    parties.keep('commit-12-provider', providerGroup('DE-GEF adds an EVSE group Highway, names it Autobahn and removes it', groupAdded, groupRenamed, groupRemoved({ en: 'Autobahn' })));
    P.refused('owner-of-what-was-removed', 'An e-mobility provider adds an EVSE group of the identification of one of the charging station operator of its prefix, removes it and then renames it, in one change set it alone signs: once its group is removed, the change is one of the group of the operator, which the provider does not own.', `${B('4.1, Within a change set; 9.3')}; csharp-review 9`,
              'commit-12-provider-removed', providerGroup('DE-GEF adds an EVSE group Highway, removes it and names it Autobahn', groupAdded, groupRemoved({ en: 'Highway' }), groupRenamed),
              'commit-12-provider', { reason: "needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'" });

    // ---- The roaming network operator adds a grid connection point in place of a grid operator without keys
    //      (csharp-review 13). WWCP_POI.TS applies a change of a grid connection point since `1946013`, none before.
    const connection = (signers) => parties.prepare({ createdAt: minute(12), description: 'connection-1 of DE*NET, by the roaming network operator in its place', signers,
                                                      changes: [ add('GridConnectionPoint', { '@id': 'connection-1' }, [ 'GridOperator', 'DE*NET' ]) ] });
    P.then('rno-adds-grid-connection-point', 'The roaming network operator adds a grid connection point of a grid operator without keys in its place, signed by two holders with signing keys for the party.', `${B('4.1')}; csharp-review 13`,
           'commit-12-connection', connection([ alphaParty, betaParty ]));
    P.refused('rno-adds-grid-connection-point-with-keys-for-tariffs', 'The roaming network operator adds a grid connection point of a grid operator without keys in its place, signed by two holders with signing keys for tariffs alone.', `${B('4.1')}; csharp-review 13`,
              'commit-12-connection-tariffs', connection([ alphaTariffs, betaTariffs ]), 'commit-12-connection',
              { reason: "Change 0: Add of the GridConnectionPoint 'connection-1' needs" });

    // ---- EV Taler (concepts/EVTaler.md, phase 1): DE*GEF adds a signing key for payments; its merchant, the evTaler of
    //      the example of ChargingStationOperator.md, is signed by a key that may sign payments, not by one for the party,
    //      nor by the roaming network operator, which signs in place of a party without signing keys only (SignerOf of
    //      WWCP_POI3), not of DE*GEF; a charging pool naming the payment option EVTaler
    //      needs it, checked after the last change of a change set, so that one change set adds both in either order and
    //      removes the merchant only with the last pool naming EVTaler. Since WWCP_POI `76d3653` (decision D8, E1) a pool
    //      naming EVTaler names the authentication mode SecureDynamicQRCode as well, checked after the last change of a
    //      change set too: here on its display, in any order with the option, not removed while it names it.
    const EV_TALER_BASIS = `${B('4.1')}; ${EV_TALER_DOC}`;
    const QR_BASIS       = `${B('4.1')}; libs/WWCP_POI/docs/ChargingPool.md, Authentication modes`;
    quoted('libs/WWCP_POI/docs/ChargingPool.md', 'a pool naming it, as it is at\nruntime, also names the [authentication mode](#authentication-modes) `SecureDynamicQRCode`, its own or of a template,\nchecked as well after the last change of a change set',
           'that a pool naming EVTaler names SecureDynamicQRCode');
    const QR_CODE        = { type: 'SecureDynamicQRCode', channels: [ 'Display' ] };
    S('a change of the `evTaler` of a charging station operator, an element change within it as well, and of the\n`webPaymentURL`', 'that a change of the merchant is signed for payments');
    S('so the RNO\nsigns in place of a party without signing keys', 'that the roaming network operator signs in place of a party without signing keys');
    quoted(EV_TALER_DOC, 'checked\n  when the operator is made and after the last change of a change set, so that one change set may add both in either\n  order, and remove `evTaler` only with the last `EVTaler`.',
           'when a pool naming EVTaler is checked for the merchant');

    const merchant    = evTalerOfTheExample();
    const gefPayments = keyOf('Ed25519', seedOf('DE*GEF, payments'), { notAfter: NOT_AFTER, usages: [ 'payments' ] });

    parties.take('evtaler-key', parties.prepare({ createdAt: minute(13), description: 'DE*GEF adds a signing key for payments', signers: [ gefParty ],
                                                changes: [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', found(parties, 'ChargingStationOperator', 'DE*GEF', 'signingKeys'), inOrder([ gefRenewed, gefParty, gefPayments ])) ] }));

    const merchantAdded  = update('ChargingStationOperator', 'DE*GEF', 'evTaler', found(parties, 'ChargingStationOperator', 'DE*GEF', 'evTaler'), merchant);
    const poolNamesIt    = update('ChargingPool', 'DE*GEF*P1', 'paymentOptions', found(parties, 'ChargingPool', 'DE*GEF*P1', 'paymentOptions'), [ 'EVTaler' ]);
    const poolQR         = update('ChargingPool', 'DE*GEF*P1', 'authenticationModes', found(parties, 'ChargingPool', 'DE*GEF*P1', 'authenticationModes'), [ QR_CODE ]);
    const paying         = (description, changes, signers) => parties.prepare({ createdAt: minute(14), description, changes, signers });

    parties.keep('evtaler-merchant', paying('DE*GEF names its EV Taler merchant', [ merchantAdded ], [ gefPayments ]));
    const forPayments = { reason: "needs a signature by a signing key of the ChargingStationOperator 'DE*GEF' that may sign 'payments'!" };
    P.refused('evtaler-merchant-signed-for-party', 'A charging station operator names its EV Taler merchant, signed by its signing key for the party alone: a change of evTaler needs a key that may sign payments.', EV_TALER_BASIS,
              'evtaler-merchant-party', paying('DE*GEF names its EV Taler merchant', [ merchantAdded ], [ gefParty ]), 'evtaler-merchant', forPayments);
    P.refused('evtaler-merchant-signed-for-infrastructure', 'A charging station operator names its EV Taler merchant, signed by its signing key for infrastructure alone.', EV_TALER_BASIS,
              'evtaler-merchant-infrastructure', paying('DE*GEF names its EV Taler merchant', [ merchantAdded ], [ gefRenewed ]), 'evtaler-merchant', forPayments);
    P.refused('evtaler-merchant-signed-by-rno', 'The roaming network operator names the EV Taler merchant of a charging station operator with signing keys, signed by two holders with signing keys for the party: it signs in place of a party without signing keys only.', EV_TALER_BASIS,
              'evtaler-merchant-rno', paying('DE*GEF names its EV Taler merchant, by the roaming network operator', [ merchantAdded ], [ alphaParty, betaParty ]), 'evtaler-merchant',
              { reason: "needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!" });

    parties.keep('evtaler-both', paying('DE*GEF names its EV Taler merchant, Jena Paradies the payment option EVTaler', [ merchantAdded, poolNamesIt, poolQR ], [ gefPayments, gefRenewed ]));
    const noQR       = { reason: "The charging pool 'DE*GEF*P1' names the payment option 'EVTaler' without the authentication mode 'SecureDynamicQRCode': an EV Taler session names the one-time password its EVSE gives right then!" };
    P.refused('evtaler-pool-without-qr-code', 'A charging station operator names its EV Taler merchant and a charging pool of it the payment option EVTaler, but not the authentication mode SecureDynamicQRCode.', QR_BASIS,
              'evtaler-without-qr', paying('DE*GEF names its EV Taler merchant, Jena Paradies the payment option EVTaler', [ merchantAdded, poolNamesIt ], [ gefPayments, gefRenewed ]), 'evtaler-both', noQR);
    P.then('evtaler-qr-code-first', 'One change set names the authentication mode SecureDynamicQRCode of a charging pool first, then the EV Taler merchant of its operator and the payment option EVTaler of the pool: checked after its last change.', QR_BASIS,
           'evtaler-qr-first', paying('Jena Paradies names its secure dynamic QR code, DE*GEF its EV Taler merchant, Jena Paradies the payment option EVTaler', [ poolQR, merchantAdded, poolNamesIt ], [ gefRenewed, gefPayments ]));
    const noMerchant = { reason: "The charging pool 'DE*GEF*P1' names the payment option 'EVTaler', but its operator 'DE*GEF' has no EV Taler merchant!" };
    P.refused('evtaler-pool-without-merchant', 'A charging pool names the payment option EVTaler, its operator no EV Taler merchant.', EV_TALER_BASIS,
              'evtaler-pool', paying('Jena Paradies names the payment option EVTaler', [ poolNamesIt, poolQR ], [ gefRenewed ]), 'evtaler-both', noMerchant);
    P.then('evtaler-pool-before-merchant', 'One change set names the payment option EVTaler of a charging pool first, then the EV Taler merchant of its operator: checked after its last change.', EV_TALER_BASIS,
           'evtaler-pool-first', paying('Jena Paradies names the payment option EVTaler, DE*GEF its EV Taler merchant', [ poolNamesIt, poolQR, merchantAdded ], [ gefRenewed, gefPayments ]));

    parties.take('evtaler-both', paying('DE*GEF names its EV Taler merchant, Jena Paradies the payment option EVTaler', [ merchantAdded, poolNamesIt, poolQR ], [ gefPayments, gefRenewed ]));
    P.accepted('evtaler-merchant-and-pool', 'A charging station operator names its EV Taler merchant, signed by its key for payments, and a charging pool of it the payment option EVTaler, in one change set.', EV_TALER_BASIS);

    const merchantRemoved = unset('ChargingStationOperator', 'DE*GEF', 'evTaler', found(parties, 'ChargingStationOperator', 'DE*GEF', 'evTaler'));
    const poolNamesNone   = unset('ChargingPool', 'DE*GEF*P1', 'paymentOptions', found(parties, 'ChargingPool', 'DE*GEF*P1', 'paymentOptions'));
    const leavingTaler    = (description, changes, signers) => parties.prepare({ createdAt: minute(15), description, changes, signers });

    const qrRemoved       = unset('ChargingPool', 'DE*GEF*P1', 'authenticationModes', found(parties, 'ChargingPool', 'DE*GEF*P1', 'authenticationModes'));
    const qrOverBLE       = update('ChargingPool', 'DE*GEF*P1', 'authenticationModes', found(parties, 'ChargingPool', 'DE*GEF*P1', 'authenticationModes'), [ { ...QR_CODE, channels: [ 'BLE', 'Display' ] } ]);
    parties.keep('evtaler-qr-over-ble', leavingTaler('Jena Paradies gives its secure dynamic QR code over BLE as well', [ qrOverBLE ], [ gefRenewed ]));
    P.refused('evtaler-qr-code-removed-while-named', 'A charging pool naming the payment option EVTaler removes the authentication mode SecureDynamicQRCode.', QR_BASIS,
              'evtaler-qr-removed', leavingTaler('Jena Paradies names no authentication mode', [ qrRemoved ], [ gefRenewed ]), 'evtaler-qr-over-ble', noQR);

    parties.keep('evtaler-removed', leavingTaler('Jena Paradies names no payment option, DE*GEF no EV Taler merchant', [ poolNamesNone, merchantRemoved ], [ gefRenewed, gefPayments ]));
    P.refused('evtaler-merchant-removed-while-named', 'A charging station operator removes its EV Taler merchant while a charging pool of it names the payment option EVTaler.', EV_TALER_BASIS,
              'evtaler-removed-merchant', leavingTaler('DE*GEF names no EV Taler merchant', [ merchantRemoved ], [ gefPayments ]), 'evtaler-removed', noMerchant);
    P.then('evtaler-removed-with-the-pool', 'One change set removes the EV Taler merchant of a charging station operator first, then the payment option EVTaler of its charging pool: checked after its last change.', EV_TALER_BASIS,
           'evtaler-removed-merchant-first', leavingTaler('DE*GEF names no EV Taler merchant, Jena Paradies no payment option', [ merchantRemoved, poolNamesNone ], [ gefPayments, gefRenewed ]));

    // ---- The entities a party embeds (4.1), as WWCP_POI3 applies them and WWCP_POI.TS since `1946013`: charging tariff
    //      offers, signed by a key that may sign tariffs; the groups and offers of an e-mobility provider, its own; a grid
    //      connection point handed on within a change set, the changes after it its new maintainer's (csharp-review 9);
    //      the parking data of a parking operator and the parking spaces of a charging station operator, each its own.
    S('| `tariffs` | charging tariffs, their templates and groups, charging tariff offers |', 'that a charging tariff offer is signed for tariffs');
    S('| templates, groups and charging tariff offers | the party embedding them (the parent of an `Add`)', 'who owns the groups and offers a party embeds');
    S('| parking garages, spaces, sensors and products | their parking operator (the parent of an `Add`) |', 'who owns parking data');
    S('a grid connection point an earlier change handed\non by its new maintainer', 'who owns a grid connection point handed on within a change set');
    S('| `maintainedBy` of a grid connection point | its grid operator, its maintainer, or an identity key of the RNO |', 'who changes the maintainer of a grid connection point');

    const gefTariffs        = keyOf('Ed25519', seedOf('DE*GEF, tariffs'),         { notAfter: NOT_AFTER, usages: [ 'tariffs' ] });
    const prkIdentity       = keyOf('Ed25519', seedOf('DE*PRK, identity'));
    const prkInfrastructure = keyOf('Ed25519', seedOf('DE*PRK, infrastructure'),  { notAfter: NOT_AFTER, usages: [ 'infrastructure' ] });

    parties.take('embedded-setup', parties.prepare({
        createdAt:    minute(16),
        description:  'DE*GEF adds a signing key for tariffs, an EVSE and the EVSE group Second of it; the parking operator DE*PRK; connection-1 of DE*NET, by the roaming network operator in its place',
        changes:      [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', found(parties, 'ChargingStationOperator', 'DE*GEF', 'signingKeys'), inOrder([ gefRenewed, gefParty, gefPayments, gefTariffs ])),
                        add('EVSE', { '@id': 'DE*GEF*E1*2', maxPower: 150000 }, [ 'ChargingStation', 'DE*GEF*S1' ]),
                        add('EVSEGroup', { '@id': 'DE*GEF*EG_2', name: { en: 'Second' }, EVSEIds: [ 'DE*GEF*E1*2' ] }),
                        add('ParkingOperator', party('DE*PRK', { de: 'Parken in Jena' }, [ prkIdentity ], [ prkInfrastructure ])),
                        add('GridConnectionPoint', { '@id': 'connection-1' }, [ 'GridOperator', 'DE*NET' ]) ],
        signers:      [ gefParty, gefRenewed, alphaParty, betaParty, prkIdentity ],
    }));

    // Charging tariff offers of a charging station operator: signed for tariffs, and no two covering one EVSE for the same
    // sessions at the same times (9.4).
    const offering      = (createdAt, description, changes, signers) => parties.prepare({ createdAt, description, changes, signers });
    const highwayOffer  = add('ChargingTariffOffer', { '@id': 'gef-highway', name: { en: 'Highway, ten off' }, discount: { percent: 10 }, EVSEGroupIds: [ 'DE*GEF*EG_HW' ] },
                              [ 'ChargingStationOperator', 'DE*GEF' ]);
    const offerHighway  = () => offering(minute(17), 'DE*GEF offers ten off at the EVSE group Highway', [ highwayOffer ], [ gefTariffs ]);

    parties.keep('offer-highway', offerHighway());
    P.refused('offer-signed-for-infrastructure', 'A charging station operator adds a charging tariff offer, signed by its signing key for infrastructure alone: an offer needs a key that may sign tariffs.', B('4.1'),
              'offer-highway-infrastructure', offering(minute(17), 'DE*GEF offers ten off at the EVSE group Highway', [ highwayOffer ], [ gefRenewed ]), 'offer-highway',
              { reason: "needs a signature by a signing key of the ChargingStationOperator 'DE*GEF' that may sign 'tariffs'!" });

    parties.take('offer-highway', offerHighway());
    P.accepted('offer-added', 'A charging station operator adds a charging tariff offer at an EVSE group of its own, signed by its signing key for tariffs.', `${B('4.1; 9.4')}`);

    const fiveOff = (EVSEGroupIds) => add('ChargingTariffOffer', { '@id': 'gef-five', name: { en: 'Five off' }, discount: { percent: 5 }, EVSEGroupIds }, [ 'ChargingStationOperator', 'DE*GEF' ]);
    parties.keep('offer-second', offering(minute(18), 'DE*GEF offers five off at the EVSE group Second', [ fiveOff([ 'DE*GEF*EG_2' ]) ], [ gefTariffs ]));
    P.refused('offer-overlapping', 'A charging station operator adds a charging tariff offer covering an EVSE another offer of it covers, for the same sessions at the same times.', B('9.4'),
              'offer-five-at-highway', offering(minute(18), 'DE*GEF offers five off at the EVSE group Highway', [ fiveOff([ 'DE*GEF*EG_HW' ]) ], [ gefTariffs ]), 'offer-second',
              { reason: "of the operator 'DE*GEF' overlap at the EVSE 'DE*GEF*E1*1'" });

    // The groups and offers of an e-mobility provider: its own, not of the charging station operator of its prefix.
    const ofTheProvider     = { reason: "needs a signature by a signing key of the EMobilityProvider 'DE-GEF'!" };
    const favourites        = add('EVSEGroup', { '@id': 'DE*GEF*EG_FAV', name: { en: 'Favourites' }, EVSEIds: [ 'DE*GEF*E1*1' ] }, [ 'EMobilityProvider', 'DE-GEF' ]);
    const favouritesOffer   = add('ChargingTariffOffer', { '@id': 'emp-favourites', name: { en: 'Favourites, five off' }, discount: { percent: 5 }, EVSEGroupIds: [ 'DE*GEF*EG_FAV' ] },
                                  [ 'EMobilityProvider', 'DE-GEF' ]);
    P.then('offer-of-a-provider', 'An e-mobility provider adds an EVSE group of its own and a charging tariff offer at it, signed by its signing key.', B('4.1; 9.3; 9.4'),
           'offer-provider', offering(minute(18), 'DE-GEF adds its EVSE group Favourites and five off at it', [ favourites, favouritesOffer ], [ empSigning ]));
    P.refused('offer-of-a-provider-signed-by-the-operator', 'The EVSE group and the charging tariff offer of an e-mobility provider, signed by the signing keys for infrastructure and tariffs of the charging station operator of its prefix: what a provider embeds is its own.', B('4.1; 9.3'),
              'offer-provider-by-operator', offering(minute(18), 'DE-GEF adds its EVSE group Favourites and five off at it', [ favourites, favouritesOffer ], [ gefRenewed, gefTariffs ]), 'offer-provider',
              ofTheProvider);

    // Two offers of an e-mobility provider no more than two of an operator cover one EVSE for the same sessions at the
    // same times (9.4; NewProviderOfferOverlap of WWCP_POI3, providerOverlaps of WWCP_POI.TS), in the words both give -
    // but for which of the two offers each names first.
    const favouritesTen     = add('ChargingTariffOffer', { '@id': 'emp-favourites-ten', name: { en: 'Favourites, ten off' }, discount: { percent: 10 }, EVSEGroupIds: [ 'DE*GEF*EG_FAV' ] },
                                  [ 'EMobilityProvider', 'DE-GEF' ]);
    P.refused('offer-of-a-provider-overlapping', 'An e-mobility provider adds an EVSE group of its own and two charging tariff offers at it, five and ten off, signed by its signing key: both cover its EVSE for the same sessions at the same times.', B('9.4'),
              'offer-provider-overlapping', offering(minute(18), 'DE-GEF adds its EVSE group Favourites, five and ten off at it', [ favourites, favouritesOffer, favouritesTen ], [ empSigning ]), 'offer-provider',
              { reason: "of the e-mobility provider 'DE-GEF' must not overlap: they cover the EVSE 'DE*GEF*E1*1' for the same sessions at the same times!" });

    const providerGroups    = [ add('ChargingStationGroup', { '@id': 'DE*GEF*SG_FAV', name: { en: 'Favourite stations' }, chargingStationIds: [ 'DE*GEF*S1' ] }, [ 'EMobilityProvider', 'DE-GEF' ]),
                                add('ChargingPoolGroup',    { '@id': 'DE*GEF*PG_FAV', name: { en: 'Favourite pools' },    chargingPoolIds:    [ 'DE*GEF*P1' ] }, [ 'EMobilityProvider', 'DE-GEF' ]) ];
    P.then('groups-of-a-provider', 'An e-mobility provider adds a charging station group and a charging pool group of its own, signed by its signing key.', B('4.1; 9.3'),
           'groups-provider', offering(minute(18), 'DE-GEF adds its groups Favourite stations and Favourite pools', providerGroups, [ empSigning ]));
    P.refused('groups-of-a-provider-signed-by-the-operator', 'The charging station group and charging pool group of an e-mobility provider, signed by the signing key for infrastructure of the charging station operator of its prefix.', B('4.1; 9.3'),
              'groups-provider-by-operator', offering(minute(18), 'DE-GEF adds its groups Favourite stations and Favourite pools', providerGroups, [ gefRenewed ]), 'groups-provider',
              ofTheProvider);

    // A grid connection point of a grid operator without keys, handed on to a charging station operator: by the roaming
    // network operator in place of the grid operator; a change of it after the handing on, in the same change set, is
    // the new maintainer's, one before it still the grid operator's (csharp-review 9, 13).
    const handedOn  = update('GridConnectionPoint', 'connection-1', 'maintainedBy', found(parties, 'GridConnectionPoint', 'connection-1', 'maintainedBy'),
                             { entityType: 'ChargingStationOperator', entityId: 'DE*GEF' });
    const named     = update('GridConnectionPoint', 'connection-1', 'name', found(parties, 'GridConnectionPoint', 'connection-1', 'name'), { en: 'Jena Paradies' });
    const pointed   = (description, changes, signers) => parties.prepare({ createdAt: minute(19), description, changes, signers });
    const POINT_BASIS = `${B('4.1, Within a change set')}; csharp-review 9, 13`;

    P.then('grid-connection-point-handed-on', 'The roaming network operator, in place of a grid operator without keys, hands a grid connection point on to a charging station operator, which names it in the same change set: the change after the handing on is the new maintainer\'s.', POINT_BASIS,
           'point-handed-on', pointed('DE*NET hands connection-1 on to DE*GEF, which names it', [ handedOn, named ], [ alphaParty, betaParty, gefRenewed ]));

    // The holders of the quorum of the RNO counted together over the kinds of keys one signature may be of: the
    // maintainer of a grid connection point of a grid operator without keys is changed by the signing keys of the RNO
    // in its place or by its identity keys, so one holder signing with its signing key and the other with its identity
    // key are two (WWCP_POI3; WWCP_POI.TS up to 0.9.0 counted each kind alone and refused it, since `d889c35` as C#).
    S('`minConsensus` and the recovery of other parties identity keys, of the kinds the rules above allow for one\nsignature', 'that the holders of a quorum may sign with keys of the kinds one signature may be of');
    P.then('grid-connection-point-handed-on-by-keys-of-two-kinds', 'The roaming network operator, in place of a grid operator without keys, hands a grid connection point on to a charging station operator, which names it: one holder of its quorum signs with its signing key, the other with its identity key, and the two holders are counted together.', `${B('4.1, Quorum; Within a change set')}`,
           'point-handed-on-two-kinds', pointed('DE*NET hands connection-1 on to DE*GEF, which names it', [ handedOn, named ], [ alphaParty, betaIdentity, gefRenewed ]));
    P.refused('grid-connection-point-handed-on-unsigned-by-its-maintainer', 'The roaming network operator hands a grid connection point of a grid operator without keys on to a charging station operator and names it, in one change set it alone signs: the name, changed after the handing on, is the new maintainer\'s.', POINT_BASIS,
              'point-handed-on-by-rno', pointed('DE*NET hands connection-1 on to DE*GEF and names it', [ handedOn, named ], [ alphaParty, betaParty ]), 'point-handed-on',
              { reason: "Change 1: UpdateProperty of the GridConnectionPoint 'connection-1' ('name') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!" });
    P.then('grid-connection-point-named-then-handed-on', 'The roaming network operator names a grid connection point of a grid operator without keys, then hands it on to a charging station operator, in one change set it alone signs: the change before the handing on is still the grid operator\'s.', POINT_BASIS,
           'point-named-first', pointed('DE*NET names connection-1, then hands it on to DE*GEF', [ named, handedOn ], [ alphaParty, betaParty ]));

    // Parking data: a parking operator's own, and a parking space of a charging station operator its own.
    const parking   = (description, changes, signers) => parties.prepare({ createdAt: minute(20), description, changes, signers });
    const garage    = [ add('ParkingGarage',  { '@id': 'garage-1', name: { de: 'Parkhaus Paradies' } }, [ 'ParkingOperator', 'DE*PRK' ]),
                        add('ParkingSpace',   { '@id': 'space-1', parkingGarageId: 'garage-1' },         [ 'ParkingOperator', 'DE*PRK' ]),
                        add('ParkingProduct', { '@id': 'P1', minDuration: 0 },                           [ 'ParkingOperator', 'DE*PRK' ]) ];
    const gefSpace  = [ add('ParkingSpace', { '@id': 'gef-space-1' }, [ 'ChargingStationOperator', 'DE*GEF' ]) ];

    P.then('parking-data-added', 'A parking operator adds a parking garage, a parking space in it and a parking product, signed by its signing key for infrastructure; the parking product has no timestamps.', B('4; 4.1'),
           'parking-added', parking('DE*PRK adds the garage Parkhaus Paradies, a space in it and the product P1', garage, [ prkInfrastructure ]));
    P.refused('parking-data-signed-by-another-party', 'The parking garage, space and product of a parking operator, signed by the signing key for infrastructure of a charging station operator.', B('4.1'),
              'parking-added-by-gef', parking('DE*PRK adds the garage Parkhaus Paradies, a space in it and the product P1', garage, [ gefRenewed ]), 'parking-added',
              { reason: "needs a signature by a signing key of the ParkingOperator 'DE*PRK'!" });
    P.then('parking-space-of-an-operator', 'A charging station operator adds a parking space of its own, signed by its signing key for infrastructure.', B('4.1'),
           'gef-space', parking('DE*GEF adds the parking space gef-space-1', gefSpace, [ gefRenewed ]));
    P.refused('parking-space-of-an-operator-signed-by-a-parking-operator', 'The parking space of a charging station operator, signed by the signing key for infrastructure of a parking operator.', B('4.1'),
              'gef-space-by-prk', parking('DE*GEF adds the parking space gef-space-1', gefSpace, [ prkInfrastructure ]), 'gef-space',
              { reason: "needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!" });

    // ---- The web payment page (WWCP_POI `848cc52`; ChargingStationOperator.md, Web payment page): whoever changes the
    //      webPaymentURL of an operator, a pool or a station redirects payments, so a change of it is signed by a key
    //      that may sign payments; adding a station with one, or a pool by one of its stations, by one key that may sign
    //      infrastructure and payments both (POIKeyUsages.Of of WWCP_POI3, usagesOf of WWCP_POI.TS) - two keys naming one
    //      each do not. The templates that may give one are not in these histories (their effective content).
    S('and of the\n`webPaymentURL` of an operator, a pool, a station or their templates the usage `payments`.', 'that a change of the web payment page is signed for payments');
    S('Adding a pool, a station or\ntheir templates with a `webPaymentURL`, a pool by one of its stations as well, needs a key that may sign both\n`infrastructure` and `payments`.', 'that adding one with a web payment page needs a key for infrastructure and payments');
    quoted(EV_TALER_DOC, 'a change of it - of the operator, a pool, a station or their templates - is signed by a key that may sign `payments`,\nand adding a pool, a station or a template with one by a key that may sign both `infrastructure` and `payments`, a pool\nwith a station that has one as well.',
           'who signs the web payment page');

    const WEB_PAYMENT_BASIS = `${B('4.1')}; ${EV_TALER_DOC}, Web payment page`;
    const gefBoth           = keyOf('Ed25519', seedOf('DE*GEF, infrastructure and payments'), { notAfter: NOT_AFTER, usages: [ 'infrastructure', 'payments' ] });
    const PAGE              = 'https://pay.gef.example/';

    parties.take('web-payment-key', parties.prepare({ createdAt: minute(21), description: 'DE*GEF adds a signing key for infrastructure and payments', signers: [ gefParty ],
                                                     changes: [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', found(parties, 'ChargingStationOperator', 'DE*GEF', 'signingKeys'),
                                                                       inOrder([ gefRenewed, gefParty, gefPayments, gefTariffs, gefBoth ])) ] }));

    const paged      = (description, changes, signers) => parties.prepare({ createdAt: minute(22), description, changes, signers });
    const pageOf     = (entityType, entityId, url) => update(entityType, entityId, 'webPaymentURL', found(parties, entityType, entityId, 'webPaymentURL'), url);
    const pageNeeds  = (entityType, entityId, usages) =>
        ({ reason: `UpdateProperty of the ${entityType} '${entityId}' ('webPaymentURL') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF' that may sign ${usages}!` });
    const addNeeds   = (entityType, entityId) =>
        ({ reason: `Add of the ${entityType} '${entityId}' needs a signature by a signing key of the ChargingStationOperator 'DE*GEF' that may sign 'infrastructure' and 'payments'!` });

    for (const [ entityType, entityId, what, url ] of [ [ 'ChargingStationOperator', 'DE*GEF',    'operator', PAGE ],
                                                        [ 'ChargingPool',            'DE*GEF*P1', 'pool',     `${PAGE}jena-paradies` ],
                                                        [ 'ChargingStation',         'DE*GEF*S1', 'station',  `${PAGE}jena-paradies/s1` ] ]) {
        const named = `${entityType === 'ChargingStationOperator' ? 'DE*GEF names its' : `DE*GEF names, for ${entityId},`} web payment page`;
        P.then(`web-payment-${what}-signed-for-payments`, `A charging station operator names the web payment page of ${what === 'operator' ? 'itself' : `its charging ${what}`}, signed by its signing key for payments.`, WEB_PAYMENT_BASIS,
               `web-payment-${what}`, paged(named, [ pageOf(entityType, entityId, url) ], [ gefPayments ]));
        for (const [ signer, key ] of [ [ 'infrastructure', gefRenewed ], ...(what === 'operator' ? [ [ 'party', gefParty ] ] : []) ])
            P.refused(`web-payment-${what}-signed-for-${signer}`, `A charging station operator names the web payment page of ${what === 'operator' ? 'itself' : `its charging ${what}`}, signed by its signing key for ${signer} alone: whoever changes it redirects payments.`, WEB_PAYMENT_BASIS,
                      `web-payment-${what}-${signer}`, paged(named, [ pageOf(entityType, entityId, url) ], [ key ]), `web-payment-${what}`, pageNeeds(entityType, entityId, "'payments'"));
    }

    // A station added with a web payment page, and a pool added without one, but with a station that has one; what they
    // embed with its timestamps, as an Add gives them.
    const stamped    = { created: minute(22), lastChange: minute(22) };
    const stationS3  = (more = {}) => ({ '@id': 'DE*GEF*S3',
                                         EVSEs: [ { '@id': 'DE*GEF*E3*1', maxPower: 22000, ...stamped } ], ...stamped, ...more });
    const stationAdd = (more) => add('ChargingStation', stationS3(more), [ 'ChargingPool', 'DE*GEF*P1' ]);
    const poolAdd    = (more) => add('ChargingPool', { '@id': 'DE*GEF*P2', name: { en: 'Jena Lobeda' }, chargingStations: [ { ...stationS3(more), '@id': 'DE*GEF*S4', EVSEs: [ { '@id': 'DE*GEF*E4*1', maxPower: 22000, ...stamped } ] } ] });
    const withPage   = { webPaymentURL: `${PAGE}jena-paradies/s3` };

    P.then('web-payment-station-added-with-it', 'A charging station operator adds a charging station naming its web payment page, signed by its signing key for infrastructure and payments.', WEB_PAYMENT_BASIS,
           'web-payment-station-added', paged('DE*GEF adds the station DE*GEF*S3 with its web payment page', [ stationAdd(withPage) ], [ gefBoth ]));
    P.refused('web-payment-station-added-with-it-signed-for-infrastructure', 'A charging station operator adds a charging station naming its web payment page, signed by its signing key for infrastructure alone.', WEB_PAYMENT_BASIS,
              'web-payment-station-added-infrastructure', paged('DE*GEF adds the station DE*GEF*S3 with its web payment page', [ stationAdd(withPage) ], [ gefRenewed ]), 'web-payment-station-added',
              addNeeds('ChargingStation', 'DE*GEF*S3'));
    P.refused('web-payment-station-added-with-it-signed-by-two-keys', 'A charging station operator adds a charging station naming its web payment page, signed by its signing key for infrastructure and by its signing key for payments: one key has to name both.', WEB_PAYMENT_BASIS,
              'web-payment-station-added-two-keys', paged('DE*GEF adds the station DE*GEF*S3 with its web payment page', [ stationAdd(withPage) ], [ gefRenewed, gefPayments ]), 'web-payment-station-added',
              addNeeds('ChargingStation', 'DE*GEF*S3'));
    P.then('web-payment-station-added-without-it', 'A charging station operator adds a charging station without a web payment page, signed by its signing key for infrastructure alone, as before.', WEB_PAYMENT_BASIS,
           'web-payment-station-added-without', paged('DE*GEF adds the station DE*GEF*S3', [ stationAdd() ], [ gefRenewed ]));

    P.then('web-payment-pool-added-by-its-station', 'A charging station operator adds a charging pool without a web payment page, but with a charging station naming one, signed by its signing key for infrastructure and payments.', WEB_PAYMENT_BASIS,
           'web-payment-pool-added', paged('DE*GEF adds the pool DE*GEF*P2, its station DE*GEF*S4 with its web payment page', [ poolAdd(withPage) ], [ gefBoth ]));
    P.refused('web-payment-pool-added-by-its-station-signed-for-infrastructure', 'A charging station operator adds a charging pool without a web payment page, but with a charging station naming one, signed by its signing key for infrastructure alone: a pool by one of its stations as well.', WEB_PAYMENT_BASIS,
              'web-payment-pool-added-infrastructure', paged('DE*GEF adds the pool DE*GEF*P2, its station DE*GEF*S4 with its web payment page', [ poolAdd(withPage) ], [ gefRenewed ]), 'web-payment-pool-added',
              addNeeds('ChargingPool', 'DE*GEF*P2'));

    // ---- Required roles (POI3-ISSUES.md S24; WWCP_POI `12e993a`, RoamingNetworkCommitSignatureRoles.KeyMaySignIn, and
    //      keyMaySignIn of WWCP_POI.TS): a history requiring commits to be signed in the role of the roaming network
    //      operator counts a signature in it only by a signing key the version the commit leads to certifies for it - a
    //      role is no more than what a signature says. Every commit of the history before is signed so; the next one, a
    //      change of the name of DE*GEF, signed anew: by a key of DE*GEF naming DE*RNO as its signer, as a witness only,
    //      or by both the key of DE*GEF and that of Alpha. The verifier checks no signature here, only who may sign in it.
    S('A signature counts for a\nrequired role only by a key that may sign in it, as far as the version tells: in the role `roamingNetworkOperator` a\nsigning key certified for the RNO (8.6)','that a required role counts only by a key that may sign in it');
    const ROLES      = { requiredSignatureRoles: [ 'roamingNetworkOperator' ] };
    const ROLE_BASIS = `${B('5.4')}; POI3-ISSUES.md S24`;
    const renaming   = parties.prepare({ createdAt: minute(23), description: 'DE*GEF renames itself', signers: [ gefParty ],
                                         changes: [ update('ChargingStationOperator', 'DE*GEF', 'name', found(parties, 'ChargingStationOperator', 'DE*GEF', 'name'), { en: 'GraphDefined Charging' }) ] });

    P.then('required-role-rno', 'With the role of the roaming network operator required, a commit signed in it by a signing key certified for the roaming network operator.', ROLE_BASIS,
           'role-rno', renaming, ROLES);
    P.refused('required-role-rno-by-a-key-of-a-party', 'With the role of the roaming network operator required, a commit signed in it, naming DE*RNO its signer, by a signing key of DE*GEF: no key the version certifies for the roaming network operator.', ROLE_BASIS,
              'role-rno-by-gef', parties.resign(renaming, [ { key: gefParty } ]), 'role-rno',
              { ...ROLES, reason: "is not signed in the role 'roamingNetworkOperator' by a key that may sign in it!" });
    P.refused('required-role-missing', 'With the role of the roaming network operator required, a commit signed by the signing key of Alpha as a witness only.', ROLE_BASIS,
              'role-witness', parties.resign(renaming, [ { key: alphaParty, role: 'witness' } ]), 'role-rno',
              { ...ROLES, reason: "is not signed in the role 'roamingNetworkOperator'!" });
    P.then('required-role-rno-besides-a-key-of-a-party', 'With the role of the roaming network operator required, a commit signed in it by a signing key of DE*GEF and by the signing key of Alpha: one key that may sign in it is enough.', ROLE_BASIS,
           'role-rno-and-gef', parties.resign(renaming, [ { key: gefParty }, { key: alphaParty } ]), ROLES);

    // ---- Where drivers ask for offers (EV Taler, phase 3; WWCP_POI `62390ca`, WWCP_POI.TS `a7e8775`): the EV Taler
    //      merchant of DE*GEF named again with its offersURL, signed by its key for payments as every change of evTaler,
    //      not by its key for infrastructure.
    const OFFERS_URL = 'https://poi.gef.example/RNs/QA/';
    const offersAt   = (signers) => parties.prepare({ createdAt: minute(24), description: 'DE*GEF names its EV Taler merchant, where drivers ask for offers', signers,
                                                      changes: [ update('ChargingStationOperator', 'DE*GEF', 'evTaler', found(parties, 'ChargingStationOperator', 'DE*GEF', 'evTaler'), { ...merchant, offersURL: OFFERS_URL }) ] });
    P.then('evtaler-merchant-offers-url', 'A charging station operator names its EV Taler merchant with the URL where drivers ask for offers, signed by its signing key for payments.', EV_TALER_BASIS,
           'evtaler-offers', offersAt([ gefPayments ]));
    P.refused('evtaler-merchant-offers-url-signed-for-infrastructure', 'A charging station operator names its EV Taler merchant with the URL where drivers ask for offers, signed by its signing key for infrastructure alone.', EV_TALER_BASIS,
              'evtaler-offers-infrastructure', offersAt([ gefRenewed ]), 'evtaler-offers', forPayments);

    // ---- Preconditions (4): the ETag an entity must still have, over the canonical JSON of its representation as the
    //      roaming network embeds it, refused where it changed or where no entity has it; and a change set as WWCP_POI3
    //      writes it again, it and its commit identified and signed so (RoamingNetworkPrecondition.TryParse,
    //      ParseMandatoryText, RoamingNetworkCommit.TryParse; WWCP_POI.TS since `791219c`): the texts of a precondition
    //      trimmed, none written where there are none, no metadata holding nothing. Each change set renames DE*GEF,
    //      signed by its key for the party.
    S('**Preconditions** (optional, written only when there are any, signed with the change set): the ETag an\nentity MUST still have for the change set to apply',
      'what a precondition is');
    S('The ETag of an\nentity is the one of its representation as the roaming network embeds it, with everything it embeds: over\nits canonical JSON (section 1)',
      'over what the ETag of an entity is');
    S('A change set whose preconditions\ndo not all hold in the version it is applied to MUST be refused', 'that a change set whose preconditions do not hold is refused');
    const PRE_BASIS   = B('4');
    const WRITTEN     = `${B('4')}; WWCP_POI3 RoamingNetworkPrecondition.TryParse and RoamingNetworkCommit.TryParse, as it writes a change set again; WWCP_POI.TS 791219c`;
    const gefNow      = parties.head.content.chargingStationOperators.find(operator => operator['@id'] === 'DE*GEF') ?? fail('history-parties: no DE*GEF');
    const gefETag     = [ 'json', 'sha256', 'hex', sha256(utf8(canonical(gefNow))) ];
    const networkETag = eTagsOf(parties.head.content)[0];
    const pre         = (entityType, entityId, eTag) => ({ entityType, entityId, eTag });
    const naming      = (name, more = {}) => parties.prepare({ createdAt: minute(25), description: `DE*GEF names itself ${name}`, signers: [ gefParty ],
                                                               changes: [ update('ChargingStationOperator', 'DE*GEF', 'name', found(parties, 'ChargingStationOperator', 'DE*GEF', 'name'), { en: name }) ], ...more });
    const NOT_FIT     = 'The change set does not fit this version of the roaming network: ';

    P.then('precondition-held', 'A change set naming the ETags DE*GEF and the roaming network rn1 still have as its preconditions, over the canonical JSON of each as rn1 embeds it.', PRE_BASIS,
           'preconditions-held', naming('GraphDefined', { preconditions: [ pre('ChargingStationOperator', 'DE*GEF', gefETag), pre('RoamingNetwork', 'rn1', networkETag) ] }));
    P.refused('precondition-changed', 'A change set naming as the ETag DE*GEF must still have the one of the roaming network rn1.', PRE_BASIS,
              'precondition-changed', naming('GraphDefined', { preconditions: [ pre('ChargingStationOperator', 'DE*GEF', networkETag) ] }), 'preconditions-held',
              { reason: `${NOT_FIT}Precondition 0: the ChargingStationOperator 'DE*GEF' changed, it no longer has the ETag ${networkETag.join(':')}!` });
    P.refused('precondition-of-no-entity', 'A change set naming as its precondition the ETag of the charging station operator DE*XYZ, which rn1 does not have.', PRE_BASIS,
              'precondition-no-entity', naming('GraphDefined', { preconditions: [ pre('ChargingStationOperator', 'DE*XYZ', gefETag) ] }), 'preconditions-held',
              { reason: `${NOT_FIT}Precondition 0: the ChargingStationOperator 'DE*XYZ' does not exist!` });

    const untrimmed = (changeSet) => ({ ...changeSet, preconditions: changeSet.preconditions.map(item => ({ ...item, entityId: ` ${item.entityId} ` })) });
    P.then('precondition-untrimmed', 'A change set naming DE*GEF in its precondition with a space before and after it, it and its commit identified and signed as WWCP_POI3 writes it again: trimmed.', WRITTEN,
           'precondition-untrimmed', naming('GraphDefined', { preconditions: [ pre('ChargingStationOperator', 'DE*GEF', gefETag) ], given: untrimmed }));
    P.refused('precondition-untrimmed-identified-as-given', 'A change set naming DE*GEF in its precondition with a space before and after it, identified and signed as given, its commit as WWCP_POI3 writes it again: WWCP_POI3 identifies the change set as it writes it again, trimmed.', WRITTEN,
              'precondition-as-given', naming('GraphDefined', { preconditions: [ pre('ChargingStationOperator', 'DE*GEF', gefETag) ], given: untrimmed, identifiedAsGiven: true }), 'precondition-untrimmed',
              { reason: 'is not identified by its content' });
    P.then('preconditions-none-given', 'A change set naming no precondition in an empty array, it and its commit identified and signed as WWCP_POI3 writes it again: without preconditions, written only when there are any.', WRITTEN,
           'preconditions-empty', naming('GraphDefined', { given: (changeSet) => ({ ...changeSet, preconditions: [] }) }));
    P.then('metadata-nothing-given', 'A change set with metadata holding nothing, it and its commit identified and signed as WWCP_POI3 writes it again: without metadata.', WRITTEN,
           'metadata-empty', naming('GraphDefined', { given: (changeSet) => ({ ...changeSet, metadata: {} }) }));

    // ---- A change set names only what it is written with, its createdAt and roaming network as it is written again
    //      (WWCP_POI `bc554b2`, as WWCP_POI.TS since 0.4.0): what WWCP_POI3 would leave out or write otherwise as it
    //      writes the change set again, so that the same identification and signatures would be of another text. Each
    //      is identified and signed as written, without what it is given with, which WWCP_POI3 took before: refused
    //      for what it names, not for its identification.
    const ONLY      = `${B('4')}; WWCP_POI3 RoamingNetworkChangeSet.TryParse and RoamingNetworkPrecondition.TryParse, WWCP_POI bc554b2; WWCP_POI.TS 0.4.0`;
    const held      = [ pre('ChargingStationOperator', 'DE*GEF', gefETag), pre('RoamingNetwork', 'rn1', networkETag) ];
    const asWritten = parties.keep('change-set-as-written', naming('GraphDefined'));
    const writtenAt = minute(25);
    if (!writtenAt.endsWith(':00.000Z'))
        fail('history-parties: the createdAt of the change sets naming DE*GEF is not of a whole minute');
    const NOTE      = 'left out as it is written again';

    // Each twice: its commit identified and signed over the change set as given, refused by both for what it names, in
    // the same words; and its commit identified and signed over it as written, which WWCP_POI3 took before `bc554b2` -
    // refused by both for what the change set names as well, in the same words: WWCP_POI.TS reads the change set before
    // it calculates the identification of the commit, as WWCP_POI3 does. The roaming network as a number WWCP_POI3
    // refused so before as well.
    const only = (id, document, description, given, reason, taken = true) => {
        const asGiven = naming('GraphDefined', { given, commitAsGiven: true });
        P.refused(id, `${description} Its commit is identified and signed over it as given.`, ONLY,
                  document, asGiven, asWritten, { reason: reason(asGiven.commit.changeSet['@id']) });
        const written = naming('GraphDefined', { given });
        P.refused(`${id}-commit-as-written`, `${description} Its commit is identified and signed over it as it is written again${taken ? ', which WWCP_POI3 took before bc554b2' : ''}.`, ONLY,
                  `${document}-commit-as-written`, written, asWritten,
                  { reason: reason(written.commit.changeSet['@id']) });
    };

    only('change-set-unread-property', 'change-set-unread-property',
         'A change set naming a property a change set does not have, `note`, identified and signed without it: as it is written again it would be left out.',
         (changeSet) => ({ ...changeSet, note: NOTE }),
         () => "A change set must not name the property 'note'!");
    only('change-unread-property', 'change-unread-property',
         'A change set whose change names a property a change does not have, `note`, identified and signed without it.',
         (changeSet) => ({ ...changeSet, changes: changeSet.changes.map(change => ({ ...change, note: NOTE })) }),
         () => "Change 0 must not name the property 'note'!");
    only('change-set-created-at-without-milliseconds', 'created-at-without-milliseconds',
         'A change set whose createdAt is written without its milliseconds, identified and signed with them: as it is written again it would have them.',
         (changeSet) => ({ ...changeSet, createdAt: writtenAt.replace('.000Z', 'Z') }),
         (changeSetId) => `The createdAt of the change set '${changeSetId}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${writtenAt.replace('.000Z', 'Z')}'!`);
    only('change-set-created-at-with-an-offset', 'created-at-with-an-offset',
         'A change set whose createdAt is written with the offset +00:00 instead of Z, identified and signed with Z.',
         (changeSet) => ({ ...changeSet, createdAt: writtenAt.replace('Z', '+00:00') }),
         (changeSetId) => `The createdAt of the change set '${changeSetId}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${writtenAt.replace('Z', '+00:00')}'!`);
    only('change-set-roaming-network-as-a-number', 'roaming-network-as-a-number',
         'A change set naming its roaming network as the number 1, identified and signed naming rn1: a number would be written again as a text.',
         (changeSet) => ({ ...changeSet, roamingNetworkId: 1 }),
         (changeSetId) => `The roaming network of the change set '${changeSetId}' must be a text!`, false);

    // A precondition is written again as the commit is identified: both refuse it reading the change set, and neither
    // says more of it than which precondition it is.
    P.refused('precondition-unread-property', 'A change set whose first precondition names a property a precondition does not have, `note`, identified and signed without it, its commit as it is written again.', ONLY,
              'precondition-unread-property', naming('GraphDefined', { preconditions: held, given: (changeSet) => ({ ...changeSet, preconditions: changeSet.preconditions.map((item, index) => index === 0 ? { ...item, note: NOTE } : item) }) }), 'preconditions-held',
              { reason: 'Invalid precondition 0!' });

    // An entity has no effectiveTree ETag (D29): a precondition naming one, here the digest of the canonical JSON of
    // DE*GEF under that format, is refused as the change set is read.
    S('A precondition (section 4)\n  names no `effectiveTree` ETag: an entity has none', 'that a precondition names no effectiveTree ETag');
    P.refused('precondition-effective-tree', 'A change set naming as its precondition an effectiveTree ETag of DE*GEF, the digest of its canonical JSON as rn1 embeds it: an entity has no effectiveTree ETag.', `${B('8.3')}; ${PRE_BASIS}`,
              'precondition-effective-tree', naming('GraphDefined', { preconditions: [ pre('ChargingStationOperator', 'DE*GEF', [ 'effectiveTree', ...gefETag.slice(1) ]) ] }), 'preconditions-held',
              { reason: 'Invalid precondition 0!' });


    // =================================================================================================================
    //  history-operator: what is the roaming network's own - its urls - and who holds the keys of its operator (2, 4.1)
    // =================================================================================================================

    S('**Holders joining and leaving.** Who holds the keys of the RNO, and how many of the holders decide, changes as\neverything it owns',
      'that the holders of the keys of the RNO change by a change set');
    S('The rule above holds for every version, not between\nthe changes of one change set', 'that the quorum rule holds for every version, not between the changes of a change set');
    S('signed by identity keys of `minConsensus` holders of the version it is\napplied to, and by every identity key it enters anew', 'who signs a change of the holders');

    const gammaIdentity = keyOf('Ed25519', seedOf('Gamma, identity'), { holder: 'Gamma' });
    const gammaParty    = rnoSigning('Gamma, party', 'Gamma', [ 'party' ]);
    const ALPHA         = { identity: alphaIdentity, signing: alphaParty };
    const BETA          = { identity: betaIdentity,  signing: betaParty  };
    const GAMMA         = { identity: gammaIdentity, signing: gammaParty };

    const own = generatedHistory('history-operator',
                                 'The roaming network rn1 of DE*RNO, the quorum of Alpha and Beta, each with a signing key for the party: the URLs of its copies, and the holders of the keys of its operator, joining and leaving.',
                                 networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
                                 leader);
    histories.push(own);

    const O          = replaysOf(own);
    const OWN        = "the roaming network 'rn1'";
    const RNO        = "the roaming network operator 'DE*RNO'";
    const URLS_BASIS = `${B('2')}; WWCP_POI c1b641b`;
    const HOLDERS    = `${B('4.1')}, Holders joining and leaving; WWCP_POI c1b641b`;
    const urlOf      = (host, network = 'rn1') => `https://${host}/RNs/${network}`;
    const A_URL      = urlOf('alpha.example');
    const B_URL      = urlOf('beta.example');

    // ---- The URLs of its copies (2): owned by the roaming network operator, its signing keys for the party, its quorum;
    //      changed as a whole, read as a version reads them, given as the content holds them.
    const naming_    = (createdAt, description, urls, { signers = [ alphaParty, betaParty ], oldValue = found(own, 'RoamingNetwork', 'rn1', 'urls'), ...more } = {}) =>
                           own.prepare({ createdAt, description, signers,
                                         changes: [ update('RoamingNetwork', 'rn1', 'urls', oldValue === null ? undefined : oldValue, urls) ], ...more });
    const named1     = naming_(minute(1), 'rn1 names the URLs of its copies', [ A_URL, B_URL ]);

    O.then('urls-named', 'A roaming network names the URLs of its two copies, signed by signing keys of both holders of its operator.', URLS_BASIS,
           'urls-named', named1);
    O.refused('urls-signed-by-one-holder', 'A roaming network names the URLs of its copies, signed by the signing key of one of the two holders of its operator.', URLS_BASIS,
              'urls-by-one-holder', naming_(minute(1), 'rn1 names the URLs of its copies', [ A_URL, B_URL ], { signers: [ alphaParty ] }), 'urls-named',
              { reason: `needs signatures by signing keys of 2 holders of ${RNO}!` });
    O.then('urls-in-other-forms', 'A roaming network names the URLs of its copies at a port, under a path, at an IPv6 address and with a letter of its identification escaped: each is one of the roaming network.', URLS_BASIS,
           'urls-other-forms', naming_(minute(1), 'rn1 names the URLs of its copies', [ 'https://alpha.example:8443/RNs/rn1', 'https://alpha.example/api/v1/RNs/rn1', 'https://[::1]/RNs/rn1', 'https://alpha.example/RNs/r%6E1' ]));

    const urlsRefused = (id, document, description, urls, reason, { written = false, ...more } = {}) =>
        O.refused(id, description, URLS_BASIS, document, naming_(minute(1), 'rn1 names the URLs of its copies', urls, written ? {} : { content: own.head.content }), 'urls-named',
                  { ...(typeof reason === 'string' ? { reason: `Change 0: ${reason}` } : { reasons: Object.fromEntries(Object.entries(reason).map(([ key, value ]) => [ key, `Change 0: ${value}` ])) }), ...more });

    urlsRefused('urls-none',              'urls-none',           'A roaming network names its URLs as an empty array: none are left out.',                                    [],
                `The 'urls' of ${OWN} must name at least one URL, or be left out!`);
    urlsRefused('urls-no-array',          'urls-no-array',       'A roaming network names its URLs as one text, not as an array.',                                             A_URL,
                `The 'urls' of ${OWN} must be a JSON array of URLs!`);
    urlsRefused('urls-seventeen',         'urls-seventeen',      'A roaming network names 17 URLs: at most 16.',                                                               Array.from({ length: 17 }, (_, index) => urlOf(`h${index}.example`)),
                `The 'urls' of ${OWN} must name at most 16 URLs, not 17!`);
    urlsRefused('urls-twice',             'urls-twice',          'A roaming network names a URL twice.',                                                                       [ A_URL, A_URL ],
                `The 'urls' of ${OWN} must not name a URL twice!`);
    urlsRefused('urls-too-long',          'urls-too-long',       'A roaming network names a URL of 513 characters: at most 512.',                                              [ `https://${'a'.repeat(40)}.example/${'p'.repeat(448)}/RNs/rn1` ],
                `A URL of ${OWN} has 513 characters, more than 512!`);
    urlsRefused('urls-http',              'urls-http',           'A roaming network names a URL of the scheme http.',                                                          [ 'http://alpha.example/RNs/rn1' ],
                `The URL 'http://alpha.example/RNs/rn1' of ${OWN} is no https URL!`);
    urlsRefused('urls-user-information',  'urls-user',           'A roaming network names a URL with user information.',                                                       [ 'https://user@alpha.example/RNs/rn1' ],
                `The URL 'https://user@alpha.example/RNs/rn1' of ${OWN} must not name user information!`);
    urlsRefused('urls-query',             'urls-query',          'A roaming network names a URL with a query.',                                                                [ `${A_URL}?x=1` ],
                `The URL '${A_URL}?x=1' of ${OWN} is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!`);
    urlsRefused('urls-trailing-slash',    'urls-trailing-slash', 'A roaming network names a URL ending with a slash.',                                                         [ `${A_URL}/` ],
                `The URL '${A_URL}/' of ${OWN} is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!`);
    urlsRefused('urls-of-no-network',     'urls-no-network',     'A roaming network names a URL without the path of a roaming network.',                                       [ 'https://alpha.example' ],
                `The URL 'https://alpha.example' of ${OWN} is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!`);
    urlsRefused('urls-of-another-network', 'urls-other-network', 'A roaming network names a URL of another roaming network, rn2.',                                             [ urlOf('alpha.example', 'rn2') ],
                `The URL '${urlOf('alpha.example', 'rn2')}' of ${OWN} is one of the roaming network 'rn2'!`);
    urlsRefused('urls-untrimmed',         'urls-untrimmed',      'A roaming network names a URL with a space before and after it: not given as the content holds it, trimmed.', [ ` ${A_URL} ` ],
                `the property 'urls' of ${OWN} is not given as the content holds it, '["${A_URL}"]'!`);
    urlsRefused('urls-without-scheme',    'urls-without-scheme', 'A roaming network names a URL without its scheme: not given as the content holds it, with https.',           [ 'alpha.example/RNs/rn1' ],
                `the property 'urls' of ${OWN} is not given as the content holds it, '["${A_URL}"]'!`);

    // Written as the trust anchor of the roaming network takes them (8.6), since WWCP_POI 94d02a9: it names them. Each
    // commit has the ETags of its result, so nothing but the URL is wrong of it.
    S('none. Each is written as the trust anchor of the roaming network takes it (8.6): its host in ASCII, and an IPv4 address', 'how the URLs of a roaming network are written');
    for (const [ id, description, url, reason ] of [
             [ 'identification-in-another-case', 'with its identification in another case, RN1',      'https://alpha.example/RNs/RN1',         `is one of the roaming network 'RN1'!` ],
             [ 'space-in-path',                  'with a space in its path',                          'https://alpha.example/a b/RNs/rn1',     'must not contain white space, control characters or a backslash!' ],
             [ 'backslash-in-path',              'with a backslash in its path',                      'https://alpha.example/a\\b/RNs/rn1',   'must not contain white space, control characters or a backslash!' ],
             [ 'next-line-in-path',              'with the control character U+0085 in its path',      'https://alpha.example/a\u0085b/RNs/rn1', 'must not contain white space, control characters or a backslash!' ],
             [ 'port-0',                         'at the port 0',                                     'https://alpha.example:0/RNs/rn1',       'must name a valid host and, if any, a port from 1 to 65535!' ],
             [ 'port-leading-zero',              'at the port 08443',                                 'https://alpha.example:08443/RNs/rn1',   'must name a valid host and, if any, a port from 1 to 65535!' ],
             [ 'port-empty',                     'with a colon and no port',                          'https://alpha.example:/RNs/rn1',        'must name a valid host and, if any, a port from 1 to 65535!' ],
             [ 'ipv6-zone',                      'at an IPv6 address with a zone',                    'https://[fe80::1%25eth0]/RNs/rn1',      'must name a valid host and, if any, a port from 1 to 65535!' ] ])
        urlsRefused(`urls-${id}`, `urls-${id}`, `A roaming network names a URL ${description}, which its trust anchor would not take.`, [ url ], `The URL '${url}' of ${OWN} ${reason}`, { written: true });
    // A host whose last label is a number, but no IPv4 address as one is written (O17, decided by Achim on 2026-12-31).
    for (const [ id, description, host ] of [
             [ 'host-ipv4-256',          'at the host 256.1.1.1, which is no IPv4 address',                            '256.1.1.1'  ],
             [ 'host-ipv4-leading-zero', 'at the host 192.0.2.01, an IPv4 address with a leading zero',                '192.0.2.01' ] ])
        urlsRefused(`urls-${id}`, `urls-${id}`, `A roaming network names a URL ${description}: its trust anchor would not take it.`, [ `https://${host}/RNs/rn1` ],
                    `The URL 'https://${host}/RNs/rn1' of ${OWN} must name a valid host and, if any, a port from 1 to 65535!`, { written: true });
    for (const [ id, description, host ] of [
             [ 'host-last-label-0x',          'at the host mirror.0x, whose last label a browser reads as the number 0',                              'mirror.0x'           ],
             [ 'host-ipv6-ipv4-leading-zero', 'at the host [::ffff:192.0.2.01], a leading zero in the IPv4 address at the end of an IPv6 address',    '[::ffff:192.0.2.01]' ] ])
        urlsRefused(`urls-${id}`, `urls-${id}`, `A roaming network names a URL ${description}: its trust anchor would not take it.`, [ `https://${host}/RNs/rn1` ],
                    `The URL 'https://${host}/RNs/rn1' of ${OWN} must name a valid host and, if any, a port from 1 to 65535!`, { written: true, ...deviation('host-0x-or-ipv4-in-ipv6') });
    urlsRefused('urls-identification-broken-escape', 'urls-identification-broken-escape', 'A roaming network names a URL with a percent sign behind its identification.', [ `${A_URL}%` ],
                `The URL '${A_URL}%' of ${OWN} is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!`, { written: true });

    own.take('urls-named', named1);

    const element = (kind, elementId, more = {}) => ({ kind, entityType: 'RoamingNetwork', entityId: 'rn1', elementPath: [ { propertyName: 'urls', elementId } ], ...more });
    const reordered = naming_(minute(2), 'rn1 names the copy of Beta first', [ B_URL, A_URL ]);

    O.then('urls-in-another-order', 'A roaming network names the URLs of its copies in another order, the one it prefers first: their order is content.', URLS_BASIS,
           'urls-reordered', reordered);
    O.then('urls-removed', 'A roaming network names the URLs of its copies no longer.', URLS_BASIS,
           'urls-removed', own.prepare({ createdAt: minute(2), description: 'rn1 names no URLs', signers: [ alphaParty, betaParty ],
                                         changes: [ unset('RoamingNetwork', 'rn1', 'urls', found(own, 'RoamingNetwork', 'rn1', 'urls')) ] }));
    O.refused('urls-another-old-value', 'A roaming network changes its URLs, expecting as their old value another one.', URLS_BASIS,
              'urls-old-value', naming_(minute(2), 'rn1 names the copy of Beta first', [ B_URL, A_URL ], { oldValue: [ A_URL ], content: own.head.content }), 'urls-reordered',
              { reason: `Change 0: the property 'urls' is no longer the expected old value, but '${JSON.stringify([ A_URL, B_URL ])}'!` });
    for (const [ id, document, description, change ] of [
             [ 'urls-element-added',   'urls-element-added',   'A roaming network adds one URL to those of its copies, as an element.',       element('AddElement',    urlOf('gamma.example'), { newValue: urlOf('gamma.example') }) ],
             [ 'urls-element-removed', 'urls-element-removed', 'A roaming network removes one URL from those of its copies, as an element.', element('RemoveElement', A_URL) ] ])
        O.refused(id, `${description} They are changed as a whole.`, URLS_BASIS,
                  document, own.prepare({ createdAt: minute(2), description: 'rn1 changes one of its URLs', signers: [ alphaParty, betaParty ], changes: [ change ], content: own.head.content }), 'urls-reordered',
                  { reason: `Change 0: the urls of ${OWN} are changed as a whole, not element by element!` });

    // ---- Holders joining and leaving (4.1): the identity keys of the operator, their key statement, the certificates of
    //      its signing keys and, where the quorum changes, its minConsensus - signed by identity keys of the quorum of the
    //      version before and by every identity key entered anew, and, as everything the operator owns, by signing keys
    //      of the quorum of the version before; the quorum fits the keys of the version after the change set, not
    //      between its changes.
    const STATEMENT_UNTIL = '2026-11-17T08:00:00.000Z';
    const keysAs = (holders, minConsensus, signedAt, signedBy = holders.slice(0, minConsensus)) => {
        const identityKeys = inOrder(holders.map(holder => holder.identity));
        const statement    = { roamingNetworkId: 'rn1', roamingNetworkOperatorId: 'DE*RNO', identityKeys, minConsensus, signedAt, validUntil: STATEMENT_UNTIL };
        const next         = {
            identityKeys,
            keyStatement:            { ...statement, signatures: signedBy.map(({ identity: key }) => ({ algorithm: key.algorithm, keyId: key.id, value: key.sign(keyStatementSignatureInput(statement, { algorithm: key.algorithm, keyId: key.id })) })) },
            signingKeyCertificates:  holders.map(holder => certificateOf(holder.signing, holder.identity))
                                            .sort((left, right) => left.signingKey['@id'] < right.signingKey['@id'] ? -1 : 1),
        };
        return [ 'identityKeys', 'keyStatement', 'signingKeyCertificates' ].map(name => update('RoamingNetworkOperator', 'DE*RNO', name, found(own, 'RoamingNetworkOperator', 'DE*RNO', name), next[name]));
    };
    const quorumOf  = (minConsensus) => minConsensus === 1 ? unset ('RoamingNetworkOperator', 'DE*RNO', 'minConsensus', found(own, 'RoamingNetworkOperator', 'DE*RNO', 'minConsensus'))
                                                            : update('RoamingNetworkOperator', 'DE*RNO', 'minConsensus', found(own, 'RoamingNetworkOperator', 'DE*RNO', 'minConsensus') ?? undefined, minConsensus);
    const holding   = (createdAt, description, changes, signers, more = {}) => own.prepare({ createdAt, description, changes, signers, ...more });
    const same      = () => ({ content: own.head.content });

    // An identity key entered anew that does not sign.
    const unsignedBy = (key, change) => ({
        reason: `Change ${change}: UpdateProperty of the RoamingNetworkOperator 'DE*RNO' ('identityKeys') needs a signature by the new identity key '${key.id}' of ${RNO}, as the proof that it holds it!` });
    const byOneHolder = { reason: `Change 0: UpdateProperty of the RoamingNetworkOperator 'DE*RNO' ('identityKeys') needs signatures by identity keys of 2 holders of ${RNO}!` };

    // Gamma joins Alpha and Beta: two of three decide, as before.
    const gammaJoins = (signers) => holding(minute(3), 'Gamma joins Alpha and Beta', keysAs([ ALPHA, BETA, GAMMA ], 2, minute(3)), signers);

    O.then('holder-joins-two', 'A third holder joins the two of the operator, two of three deciding as before: signed by the identity keys of the two and by the one entered anew, and by the signing keys of the two.', HOLDERS,
           'gamma-joins', gammaJoins([ alphaIdentity, betaIdentity, gammaIdentity, alphaParty, betaParty ]));
    O.refused('holder-joins-without-its-key', 'A third holder joins the two of the operator, signed by the identity keys and the signing keys of the two: not by the identity key entered anew.', HOLDERS,
              'gamma-joins-unsigned', gammaJoins([ alphaIdentity, betaIdentity, alphaParty, betaParty ]), 'gamma-joins', unsignedBy(gammaIdentity, 0));
    O.refused('holder-joins-by-one-holder', 'A third holder joins the two of the operator, signed by its identity key, by the one of Alpha and by the signing keys of the two: not by identity keys of the quorum of the version before.', HOLDERS,
              'gamma-joins-by-alpha', gammaJoins([ alphaIdentity, gammaIdentity, alphaParty, betaParty ]), 'gamma-joins', byOneHolder);
    O.refused('holder-joins-by-identity-keys-alone', 'A third holder joins the two of the operator, signed by the identity keys of the two and by the one entered anew alone: its key statement and the certificates of its signing keys are, as everything the operator owns, signed by signing keys of its quorum.', HOLDERS,
              'gamma-joins-by-identity-keys', gammaJoins([ alphaIdentity, betaIdentity, gammaIdentity ]), 'gamma-joins',
              { reason: `Change 1: UpdateProperty of the RoamingNetworkOperator 'DE*RNO' ('keyStatement') needs signatures by signing keys of 2 holders of ${RNO}!` });

    // Beta leaves Alpha: one holder, the quorum of one written as none - its keys first, its quorum first.
    const betaLeaves = (changes, signers = [ alphaIdentity, betaIdentity, alphaParty, betaParty ], more = {}) => holding(minute(3), 'Beta leaves Alpha', changes, signers, more);
    const alone      = keysAs([ ALPHA ], 1, minute(3));
    const left       = betaLeaves([ ...alone, quorumOf(1) ]);

    O.then('holder-leaves-keys-first', 'One of the two holders of the operator leaves, its keys changed first, then the quorum removed: between the two changes one holder has a quorum of two.', HOLDERS,
           'beta-leaves', left);
    O.then('holder-leaves-quorum-first', 'One of the two holders of the operator leaves, the quorum removed first, then its keys changed: between the changes two holders have a quorum of one.', HOLDERS,
           'beta-leaves-quorum-first', betaLeaves([ quorumOf(1), ...alone ]));
    O.refused('holder-leaves-by-one-holder', 'One of the two holders of the operator leaves, signed by the identity key of the other and the signing keys of both: not by identity keys of the quorum of the version before, two.', HOLDERS,
              'beta-leaves-by-alpha', betaLeaves([ ...alone, quorumOf(1) ], [ alphaIdentity, alphaParty, betaParty ]), 'beta-leaves', byOneHolder);
    O.refused('holder-leaves-quorum-kept', 'One of the two holders of the operator leaves, the quorum of two kept: the version after the change set has one holder.', HOLDERS,
              'beta-leaves-quorum-kept', betaLeaves(alone, undefined, same()), 'beta-leaves',
              { reason: `The minConsensus 2 of ${RNO} needs signing keys of as many holders, not of 1!` });
    O.refused('quorum-removed-of-two-holders', 'The quorum of the operator is removed, its two holders kept: a quorum of one is not more than half of two.', HOLDERS,
              'quorum-removed', betaLeaves([ quorumOf(1) ], undefined, same()), 'beta-leaves',
              { reason: `The minConsensus 1 of ${RNO} must be more than half of the 2 holders of its signing keys!` });
    O.refused('quorum-given-as-one', 'One of the two holders of the operator leaves, the quorum given as 1 instead of removed: a quorum of one is written as none.', HOLDERS,
              'beta-leaves-quorum-one', betaLeaves([ ...alone, update('RoamingNetworkOperator', 'DE*RNO', 'minConsensus', 2, 1) ], undefined, same()), 'beta-leaves',
              { reason: `Change 3: the property 'minConsensus' of ${RNO} is given as '1', which the content does not hold at all!` });
    O.refused('quorum-above-its-holders', 'The quorum of the operator is given as 9, of its two holders.', HOLDERS,
              'quorum-nine', betaLeaves([ update('RoamingNetworkOperator', 'DE*RNO', 'minConsensus', 2, 9) ], undefined, same()), 'beta-leaves',
              { reason: `The minConsensus 9 of ${RNO} needs signing keys of as many holders, not of 2!` });

    own.take('beta-leaves', left);

    // Beta joins Alpha again: from one holder to two, both deciding - its quorum first, its keys first.
    const betaJoins = (changes, signers = [ alphaIdentity, betaIdentity, alphaParty ], more = {}) => holding(minute(4), 'Beta joins Alpha', changes, signers, more);
    const both      = keysAs([ ALPHA, BETA ], 2, minute(4));

    O.then('holder-joins-one-quorum-first', 'A second holder joins the one of the operator, both deciding, the quorum changed first, then the keys: between the changes one holder has a quorum of two.', HOLDERS,
           'beta-joins', betaJoins([ quorumOf(2), ...both ]));
    O.then('holder-joins-one-keys-first', 'A second holder joins the one of the operator, both deciding, the keys changed first, then the quorum: between the changes two holders have a quorum of one.', HOLDERS,
           'beta-joins-keys-first', betaJoins([ ...both, quorumOf(2) ]));
    O.refused('holder-joins-one-without-its-key', 'A second holder joins the one of the operator, signed by the identity key and the signing key of the one: not by the identity key entered anew.', HOLDERS,
              'beta-joins-unsigned', betaJoins([ quorumOf(2), ...both ], [ alphaIdentity, alphaParty ]), 'beta-joins', unsignedBy(betaIdentity, 1));
    O.refused('holder-joins-one-quorum-kept', 'A second holder joins the one of the operator, the quorum of one kept: not more than half of the two holders of the version after the change set.', HOLDERS,
              'beta-joins-quorum-kept', betaJoins(keysAs([ ALPHA, BETA ], 1, minute(4)), undefined, same()), 'beta-joins',
              { reason: `The minConsensus 1 of ${RNO} must be more than half of the 2 holders of its signing keys!` });
    O.refused('quorum-of-two-of-one-holder', 'The quorum of the operator is given as 2, its one holder kept.', HOLDERS,
              'quorum-two-of-one', betaJoins([ quorumOf(2) ], [ alphaIdentity, alphaParty ], same()), 'beta-joins',
              { reason: `The minConsensus 2 of ${RNO} needs signing keys of as many holders, not of 1!` });


    // =================================================================================================================
    //  history-cosigning: commit signatures naming the signatures of the change set they cover (5.4, commitSignature/v2)
    // =================================================================================================================

    S('A commit signature names the signatures of the change set it covers, `changeSetSignatures`: their `keyId`s, in the',
      'that a commit signature names the signatures of the change set it covers, 5.4');
    S('signature counts only when the signatures it names meet the requirements of the change set (section 4), checked by',
      'that a commit signature counts only when the signatures it names suffice, 5.4');
    S('that are no array of texts, name an empty `keyId` or one twice, or belong',
      'what a reader refuses of the changeSetSignatures of a signature, 5.4');
    S('valid signatures of its change set, one of each key, the first, ordered as below, so that commits taken from several',
      'that a server holding a commit takes further signatures of its change set, 5.4');
    S('and a server adds none to a commit holding such a signature.', 'that a commit holding a signature naming none takes no further signatures of its change set, 5.4');

    // DE*RNO of three holders, two of whom decide: Alpha, Beta and Gamma, each with its signing key for the party.
    const trio       = [ ALPHA, BETA, GAMMA ];
    const trioKeys   = inOrder(trio.map(holder => holder.identity));
    const trioState  = { roamingNetworkId: 'rn1', roamingNetworkOperatorId: 'DE*RNO', identityKeys: trioKeys, minConsensus: 2, signedAt: T0, validUntil: STATEMENT_UNTIL };
    const trioRno    = {
        '@id':                   'DE*RNO',
        name:                    { en: 'Roaming Network Operator' },
        minConsensus:            2,
        keyStatement:            { ...trioState, signatures: trio.map(({ identity: key }) => ({ algorithm: key.algorithm, keyId: key.id, value: key.sign(keyStatementSignatureInput(trioState, { algorithm: key.algorithm, keyId: key.id })) })) },
        signingKeyCertificates:  trio.map(holder => certificateOf(holder.signing, holder.identity)).sort((left, right) => left.signingKey['@id'] < right.signingKey['@id'] ? -1 : 1),
        identityKeys:            trioKeys,
        created:                 T0,
        lastChange:              T0,
    };

    const cos = generatedHistory('history-cosigning',
                                 'The roaming network rn1 of DE*RNO, the quorum of Alpha, Beta and Gamma, two of whom decide, each with a signing key for the party: its URLs named by a change set the signing keys of two or three of them sign, its commit signed over the signatures of the change set it names (commitSignature/v2).',
                                 networkOf(trioRno),
                                 leader);
    histories.push(cos);

    const C         = replaysOf(cos);
    const COSIGNING = `${B('5.4')}; WWCP_POI bbe1c59`;

    /** The change set naming the URLs of rn1, signed by the given signing keys in their order, its commit as the leader signs it. */
    const namingBy  = (signers) => cos.prepare({ createdAt: minute(1), description: 'rn1 names the URLs of its copies', signers,
                                                 changes: [ update('RoamingNetwork', 'rn1', 'urls', undefined, [ A_URL, B_URL ]) ] });
    /** A signer of the commit naming the signatures of the change set by the given keys, in that order. */
    const namingCS  = (key, ...named) => ({ key, changeSetSignatures: named.map(signing => signing.id) });
    const by3       = namingBy([ alphaParty, betaParty, gammaParty ]);
    const by2       = namingBy([ alphaParty, betaParty ]);
    const byAG      = namingBy([ alphaParty, gammaParty ]);
    const twoOf3    = cos.resign(by3, [ namingCS(alphaParty, alphaParty, gammaParty) ]);
    // Where the signatures a commit signature names do not suffice, both say so in these words, and why in their own.
    const notSuffice = `The signature of the commit '${by3.commit['@id']}' by roamingNetworkOperator DE*RNO with '${alphaParty.id}' at ${minute(1)} covers signatures of its change set that do not suffice: `;

    if (by3.commit['@id'] !== by2.commit['@id'] || by2.commit['@id'] !== byAG.commit['@id'])
        fail('history-cosigning: one change set signed by other keys is identified anew');

    C.then('cosigning-names-two-of-three', 'A change set signed by the signing keys of the three holders of the operator, two of whom decide; its commit signed over the signatures of Alpha and Gamma alone, which suffice.', COSIGNING,
           'cosigning-two-of-three', twoOf3);
    C.then('cosigning-names-three-in-another-order', 'A change set signed by the signing keys of the three holders of the operator; its commit signed over all three, named in another order than the change set holds them: the signature covers them in the order it names.', COSIGNING,
           'cosigning-three-reordered', cos.resign(by3, [ namingCS(alphaParty, gammaParty, alphaParty, betaParty) ]));
    C.then('cosigning-names-and-unnamed', 'A change set signed by the signing keys of the three holders of the operator; its commit signed by Alpha over the signatures of Alpha and Beta, and by Beta under commitSignature/v1, over every one.', COSIGNING,
           'cosigning-named-and-unnamed', cos.resign(by3, [ namingCS(alphaParty, alphaParty, betaParty), { key: betaParty } ]));
    C.refused('cosigning-names-one-of-three', 'A change set signed by the signing keys of the three holders of the operator, two of whom decide; its commit signed over the signature of Alpha alone, which does not suffice: the signature does not count, and the commit is refused.', COSIGNING,
              'cosigning-one-of-three', cos.resign(by3, [ namingCS(alphaParty, alphaParty) ]), 'cosigning-two-of-three',
              { reason: `${notSuffice}Change 0: UpdateProperty of the RoamingNetwork 'rn1' ('urls') needs signatures by signing keys of 2 holders of ${RNO}!` });
    C.refused('cosigning-names-none', 'A change set signed by the signing keys of the three holders of the operator; its commit signed naming none of them, an empty array: no signature of the change set suffices.', COSIGNING,
              'cosigning-none', cos.resign(by3, [ namingCS(alphaParty) ]), 'cosigning-two-of-three',
              { reason: notSuffice });
    // The signature is a valid one, made where the commit held the signatures of Alpha and Gamma.
    C.refused('cosigning-names-one-not-held', 'A change set signed by the signing keys of Alpha and Beta; its commit signed over the signatures of Alpha and Gamma, as another server holds it, of which this commit holds the one of Alpha alone.', COSIGNING,
              'cosigning-not-held', { commit: { ...by2.commit, signatures: cos.resign(byAG, [ namingCS(alphaParty, alphaParty, gammaParty) ]).commit.signatures } }, 'cosigning-two-held',
              { reason: `The signature of the commit '${by2.commit['@id']}' by '${alphaParty.id}' covers a signature of its change set by '${gammaParty.id}', which the commit does not hold here!` });
    cos.keep('cosigning-two-held', cos.resign(by2, [ namingCS(alphaParty, alphaParty, betaParty) ]));

    // What a reader refuses of the changeSetSignatures of a signature (5.4): the commit of the two of three, its signature
    // naming them otherwise; a signature of a checkpoint naming them at all.
    const withNamed = (changeSetSignatures) => ({ commit: { ...twoOf3.commit, signatures: [ { ...twoOf3.commit.signatures[0], changeSetSignatures } ] } });
    for (const [ id, description, changeSetSignatures, reason ] of [
             [ 'cosigning-named-as-a-text',   'its changeSetSignatures one text, not an array',                 alphaParty.id,                     'must be a JSON array of texts!' ],
             [ 'cosigning-named-as-a-number', 'its changeSetSignatures naming a number among the keys',        [ alphaParty.id, 7 ],              'must be a JSON array of texts!' ],
             [ 'cosigning-named-empty-key',   'its changeSetSignatures naming an empty key',                   [ alphaParty.id, '' ],             'must not name an empty key!' ],
             [ 'cosigning-named-twice',       'its changeSetSignatures naming the key of Alpha twice',         [ alphaParty.id, alphaParty.id ],  `must not name the key '${alphaParty.id}' twice!` ] ])
        C.refused(id, `The commit of a change set signed by the three holders of the operator, ${description}.`, COSIGNING,
                  id, withNamed(changeSetSignatures), 'cosigning-two-of-three', { reason: `The changeSetSignatures of a signature of a commit ${reason}` });

    const cosCheckpoint = cos.checkpoint({ createdAt: minute(1), signers: [ { key: alphaParty } ] });
    C.refused('cosigning-checkpoint-names-them', 'A checkpoint of the genesis, its signature naming changeSetSignatures, which no signature of a checkpoint names.', COSIGNING,
              'cosigning-checkpoint-naming', { ...cosCheckpoint, signatures: [ { ...cosCheckpoint.signatures[0], changeSetSignatures: [ alphaParty.id ] } ] },
              cos.keep('cosigning-checkpoint', cosCheckpoint),
              { op: 'takeCheckpoint', reason: "A signature of a checkpoint must not name the property 'changeSetSignatures'!" });

    // A commit holding a signature naming none of the signatures of its change set (commitSignature/v1) takes no further
    // ones: the same commit as another server holds it, signed by Alpha and Gamma, is refused. Whether a server takes them
    // of a commit whose commit signatures all name theirs depends on whether it holds the version the change set applies
    // to: one holding none, as for the head of a snapshot, refuses them in the words of 5.4 (below). WWCP_POI.TS keeps a
    // history to verify, the head followed by the next commit only: it takes no commit a second time.
    const atOneV1    = cos.keep('cosigning-at-one-server-v1',    cos.resign(by2,  [ { key: alphaParty } ]));
    const atAnother  = cos.keep('cosigning-at-another-server',   cos.resign(byAG, [ namingCS(betaParty, alphaParty, gammaParty) ]));
    const atOneAgain = cos.keep('cosigning-at-one-server-again', cos.resign(by2,  [ namingCS(betaParty, alphaParty, betaParty) ]));

    replay('cosigning-v1-takes-no-more', cos, 'refused', 'The commit of a change set signed by Alpha and Beta, its signature naming none of them (commitSignature/v1), then the same commit as another server holds it, signed by Alpha and Gamma: a commit holding a signature over every signature of its change set unnamed takes no further one.', COSIGNING,
           { steps: cos.steps({ op: 'append', document: atOneV1 }, { op: 'append', document: atAnother }), control: atOneAgain,
             reason: `The commit '${by2.commit['@id']}' holds a signature covering every signature of its change set unnamed (commitSignature/v1), so it takes no further ones!`, notApplicable: [ TYPESCRIPT ] });

    // A server not holding the version the change set applies to, as one started from a snapshot of the head, can not
    // check signatures of that change set (5.4, WWCP_POI f6332a9): it takes no further ones, also not with the commit taken
    // again, and a signature of the commit only naming every signature of the change set it holds. The snapshot: the
    // commit of the change set Alpha and Beta sign, Alpha's signature naming both.
    S('takes only signatures naming every signature of the change set it holds, refusing others as `The version the change',
      'that a server not holding the version a change set applies to takes only signatures naming every one of it, 5.4');
    S('its change set!`, and takes no further signatures of that change set, which it can not check either, also not with',
      'that a server not holding the version a change set applies to takes no further signatures of it, 5.4');
    const NOT_HELD       = `The version the change set of the commit '${by2.commit['@id']}' applies to is not held here, so `;
    const atOneNamed     = cos.resign(by2, [ namingCS(alphaParty, alphaParty, betaParty) ]);
    const snapshotAtOne  = cos.keepDocument('cosigning-snapshot-at-one-server', { commit: atOneNamed.commit, roamingNetwork: atOneNamed.content });
    const fromSnapshot   = (...more) => [ { op: 'fromSnapshot', document: snapshotAtOne }, ...more ];
    const SNAPSHOT_HEAD  = `${COSIGNING}; WWCP_POI f6332a9`;

    replay('cosigning-snapshot-takes-no-further-change-set-signatures', cos, 'refused', 'A history started from a snapshot of the commit of a change set signed by Alpha and Beta, then the same commit as another server holds it, signed by Alpha and Gamma: holding no version the change set applies to, it can not check the signature of Gamma, and takes none. The same commit as held is taken.', SNAPSHOT_HEAD,
           { steps: fromSnapshot({ op: 'append', document: atAnother }), control: cos.keep('cosigning-at-one-server-named', atOneNamed),
             reason: `${NOT_HELD}it takes no further signatures of its change set!`, notApplicable: [ TYPESCRIPT ] });
    replay('cosigning-snapshot-commit-signature-naming-not-every', cos, 'refused', 'A history started from a snapshot of the commit of a change set signed by Alpha and Beta, then the same commit signed besides by Gamma over the signature of Alpha alone: holding no version the change set applies to, it takes a signature of the commit only naming every signature of the change set it holds. Signed by Gamma over both, the commit is taken.', SNAPSHOT_HEAD,
           { steps: fromSnapshot({ op: 'append', document: cos.keep('cosigning-at-one-server-gamma-naming-one', cos.resign(by2, [ namingCS(alphaParty, alphaParty, betaParty), namingCS(gammaParty, alphaParty) ])) }),
             control: cos.keep('cosigning-at-one-server-gamma-naming-both', cos.resign(by2, [ namingCS(alphaParty, alphaParty, betaParty), namingCS(gammaParty, alphaParty, betaParty) ])),
             reason: `${NOT_HELD}a signature of the commit must name every signature of its change set!`, notApplicable: [ TYPESCRIPT ] });

    // A snapshot head commit whose changeSetSignatures covers a non-empty co-signing subset (2-of-3) is accepted by both
    // implementations, whereas an empty changeSetSignatures array ([] - naming no signature of the change set) is refused.
    const snapTwoOfThree = cos.keepDocument('cosigning-snapshot-two-of-three', { commit: twoOf3.commit, roamingNetwork: twoOf3.content });
    const snapNamesNone  = cos.keepDocument('cosigning-snapshot-names-none',   { commit: cos.resign(by3, [ namingCS(alphaParty) ]).commit, roamingNetwork: twoOf3.content });
    replay('cosigning-snapshot-head-two-of-three', cos, 'accepted', 'A history started from a snapshot whose head commit is signed under commitSignature/v2 over 2 of the 3 change-set signatures held.', SNAPSHOT_HEAD,
           { steps: [ { op: 'fromSnapshot', document: snapTwoOfThree }, expectHeadOf(cos, twoOf3) ] });
    replay('cosigning-snapshot-head-names-none', cos, 'refused', 'A history started from a snapshot whose head commit has a signature naming changeSetSignatures: [] (no signature of the change set): refused.', SNAPSHOT_HEAD,
           { steps: [ { op: 'fromSnapshot', document: snapNamesNone } ], control: snapTwoOfThree,
             reason: 'no signature of the change set is named!' });


    // =================================================================================================================
    //  history-epochs: three epochs, the signatures of the first checkpoint of each (11.3)
    // =================================================================================================================

    const alphaES256  = keyOf('ES256', seedOf('Alpha, ES256'),    { notAfter: NOT_AFTER, holder: 'Alpha', usages: [ 'party' ] });
    const betaEd448   = keyOf('Ed448', seedOf('Beta, Ed448', 57), { notAfter: NOT_AFTER, holder: 'Beta',  usages: [ 'party' ] });

    const epochs = generatedHistory('history-epochs',
                                    'The roaming network rn1 of DE*RNO through three epochs: the first of every algorithm, the second of ES256 and Ed25519 identified with SHA-512, the third of Ed25519 alone identified with SHA-384. Alpha signs checkpoints with an Ed25519 and an ES256 key, Beta with an Ed448 key.',
                                    networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ], [ alphaES256, alphaIdentity ], [ betaEd448, betaIdentity ] ])),
                                    leader);
    histories.push(epochs);

    const profiles = (identificationHash, signatureAlgorithms) => ({ canonicalization: S('styx-canonical-json-v1', 'the canonicalization of the profiles'), identificationHash,
                                                                      commit: CONTEXTS.commit, checkpoint: CONTEXTS.checkpoint, priceStatement: CONTEXTS.priceStatement, signatureAlgorithms });
    const by = (...keys) => keys.map(key => ({ key }));

    const renamed = (name, at, more = {}) => epochs.prepare({ createdAt: at, description: `rn1: ${name.en}`, signers: [ alphaParty, betaParty ],
                                                              changes: [ update('RoamingNetwork', 'rn1', 'name', found(epochs, 'RoamingNetwork', 'rn1', 'name'), name) ], ...more });

    const E = replaysOf(epochs);
    /** Snapshots and commits of an epoch refused, taken up below by replays and head selections. */
    const epochVectors = [];
    const reasonOf = (reason) => typeof reason === 'string' ? { reason } : { reasons: { [CSHARP]: reason.csharp, [TYPESCRIPT]: reason.typescript } };

    epochs.take('epoch-1-commit-1', renamed({ en: 'Example of three epochs' }, minute(1)));

    // The final checkpoint of an epoch (11.1, 11.2): of the head, naming the next epoch, whose number follows and whose
    // profiles a server can calculate. Each refused one identified and signed as it is given, by the same keys.
    const genesis1     = epochs.head.versions[0].commit;
    const finalOf1     = (more = {}) => epochs.checkpoint({ createdAt: minute(2), signers: by(alphaParty, betaEd448), final: true, next: { epoch: 2, profiles: profiles('sha512', [ 'ES256', 'Ed25519' ]) }, ...more });
    const finalControl = epochs.keep('epoch-1-checkpoint-0', finalOf1());
    const finalControlId = finalOf1()['@id'];
    const finalRefused = (id, description, basis, name, more, reason) =>
        E.refused(id, `${description} The final checkpoint as it is, it is taken.`, basis, name, finalOf1(more), finalControl, { op: 'takeCheckpoint', ...reasonOf(reason) });
    const withNext     = (change) => ({ patch: checkpoint => ({ ...checkpoint, next: change(copyOf(checkpoint.next)) }) });
    const withProfile  = (name, value) => withNext(next => ({ ...next, profiles: { ...next.profiles, [name]: value } }));

    finalRefused('epoch-final-next-not-following', 'The final checkpoint of the first epoch naming the epoch 3 as the next one: the next epoch is the one after it.', B('11.2'),
                 'epoch-1-checkpoint-0-next-3', withNext(next => ({ ...next, epoch: 3 })),
                 'of the epoch 1 names the epoch 3, not the next one!');
    finalRefused('epoch-final-without-next', 'A final checkpoint of the first epoch without the next epoch: a final checkpoint names it.', B('11.2'),
                 'epoch-1-checkpoint-0-without-next', { patch: checkpoint => without(checkpoint, 'next') },
                 'A final checkpoint is "final": true, with the next epoch as "next"!');
    finalRefused('epoch-final-identification-hash-unknown', "The final checkpoint of the first epoch naming the identification hash 'sha1' for the next one: a server refuses profiles it can not calculate, the identification hash is sha256, sha384 or sha512.", B('11.1'),
                 'epoch-1-checkpoint-0-sha1', withProfile('identificationHash', 'sha1'), 'The identification hash of an epoch must be sha256, sha384 or sha512!');
    finalRefused('epoch-final-canonicalization-unknown', "The final checkpoint of the first epoch naming the canonicalization 'styx-canonical-json-v2' for the next one: a server refuses profiles it can not calculate.", B('11.1'),
                 'epoch-1-checkpoint-0-canonicalization-v2', withProfile('canonicalization', 'styx-canonical-json-v2'), "Invalid next epoch of the final checkpoint: The canonicalization of an epoch must be 'styx-canonical-json-v1', the one this implementation calculates!");
    finalRefused('epoch-final-signature-algorithm-unknown', "The final checkpoint of the first epoch naming the signature algorithm 'RS1' for the next one, besides ES256 and Ed25519: a server refuses profiles it can not calculate.", B('11.1'),
                 'epoch-1-checkpoint-0-RS1', withProfile('signatureAlgorithms', [ 'ES256', 'Ed25519', 'RS1' ]),
                 "Invalid next epoch of the final checkpoint: 'RS1' is no signature algorithm this implementation signs with!");
    finalRefused('epoch-final-profile-unknown', "The final checkpoint of the first epoch naming a profile 'extra' of the next one: a server refuses profiles it can not calculate.", B('11.1'),
                 'epoch-1-checkpoint-0-profile-extra', withProfile('extra', true), "Invalid next epoch of the final checkpoint: Unknown profile 'extra' of an epoch!");
    finalRefused('epoch-final-next-property-unknown', "The final checkpoint of the first epoch naming the next epoch with a property 'comment' besides its number and profiles: an epoch names nothing else, what else it names is calculated by nobody.", B('11.1'),
                 'epoch-1-checkpoint-0-next-comment', withNext(next => ({ ...next, comment: 'more' })), "Invalid next epoch of the final checkpoint: The next epoch must not name the property 'comment'!");

    // The signature algorithms of an epoch are kept and written each once, in their ordinal order (11.1): the next epoch of
    // a final checkpoint giving them otherwise is the same epoch, the checkpoint identified and signed over them as
    // written, never as given (WWCP_POI.TS 045d32c; 0.7.0 identified it as given).
    const ALGORITHMS_GIVEN = { 'out-of-order': [ 'Ed25519', 'ES256' ], 'twice': [ 'ES256', 'Ed25519', 'ES256' ] };
    const algorithmsAs     = (algorithms) => checkpoint => ({ ...checkpoint, next: { ...checkpoint.next, profiles: { ...checkpoint.next.profiles, signatureAlgorithms: algorithms } } });
    const stepsBeforeFinal = epochs.steps();
    const finalAsGiven     = {};
    if (finalOf1().next.profiles.signatureAlgorithms.join() !== [ ...new Set(ALGORITHMS_GIVEN['twice']) ].sort().join())
        fail('history-epochs: the algorithms given are not those of the second epoch');
    for (const [ how, algorithms ] of Object.entries(ALGORITHMS_GIVEN)) {
        const asWritten = finalOf1({ givenAs: algorithmsAs(algorithms) });
        const asGiven   = finalOf1({ givenAs: algorithmsAs(algorithms), identifiedAsGiven: true });
        if (asWritten['@id'] !== finalControlId || asGiven['@id'] === finalControlId)
            fail(`history-epochs: the algorithms ${how} change the identification of the final checkpoint as written, or not as given`);
        finalAsGiven[how] = epochs.keep(`epoch-1-checkpoint-0-algorithms-${how}`, asWritten);
        E.refused(`epoch-final-algorithms-${how}-identified-as-given`, `The final checkpoint of the first epoch giving the signature algorithms of the next one ${how === 'twice' ? 'with one of them twice' : 'out of their ordinal order'}, ${JSON.stringify(algorithms)}, identified over them as given: it is identified over them as written, each once, in their ordinal order. Identified so, it is taken.`, B('11.1'),
                  `epoch-1-checkpoint-0-algorithms-${how}-identified-as-given`, asGiven, finalAsGiven[how],
                  { op: 'takeCheckpoint', reason: `The checkpoint identification '${asGiven['@id']}' is not the one of its content, '${finalControlId}'!` });
    }

    epochs.takeCheckpoint('epoch-1-checkpoint-0', finalOf1());
    const genesis2 = epochs.nextEpoch();
    const atGenesis2 = epochs.expectHead();

    for (const [ how, algorithms ] of Object.entries(ALGORITHMS_GIVEN))
        replay(`epoch-final-algorithms-${how}`, epochs, 'accepted', `The final checkpoint of the first epoch giving the signature algorithms of the next one ${how === 'twice' ? 'with one of them twice' : 'out of their ordinal order'}, ${JSON.stringify(algorithms)}, identified and signed over them as written, each once, in their ordinal order: taken, and the second epoch starts from it, its genesis identified over them as written.`, B('11.1'),
               { steps: [ ...stepsBeforeFinal, { op: 'takeCheckpoint', document: finalAsGiven[how] }, { op: 'startNextEpoch', genesisCommitId: genesis2['@id'] }, atGenesis2 ] });

    // A snapshot of the genesis of the second epoch (10.5), its commit naming the profiles of the epoch as given: identified
    // and signed over them as written, `given` changing the profiles of the commit and of the epoch of the snapshot,
    // `identifiedAsGiven` identifying and signing the commit over them as given.
    const genesis2Content    = epochs.head.content;
    const profilesOf2        = epochs.epoch.profiles;
    const snapshotOfGenesis2 = (name, { commitProfiles = profilesOf2, epochOf = { epoch: 2, profiles: commitProfiles }, identifiedAsGiven = false } = {}) => {
        const written   = without(genesis2, '@id');
        const given     = { ...written, profiles: commitProfiles };
        const over      = identifiedAsGiven ? given : written;
        const commitId  = commitIdOf(over, epochs.epoch.hash);
        const fields    = { role: 'roamingNetworkOperator', signer: leader.signer, signedAt: minute(2), algorithm: alphaParty.algorithm, keyId: alphaParty.id };
        const signature = { ...fields, value: alphaParty.sign(roleSignatureInput(CONTEXTS.commitSignature, fields, 'commit', commitAsSigned({ '@id': commitId, ...over }))) };
        return epochs.keepDocument(name, { commit: { '@id': commitId, ...given, signatures: [ signature ] }, roamingNetwork: genesis2Content, epoch: epochOf });
    };
    const snapshot2          = snapshotOfGenesis2('epoch-2-snapshot');
    const withAlgorithms     = (algorithms) => ({ ...profilesOf2, signatureAlgorithms: algorithms });

    for (const [ how, algorithms ] of Object.entries(ALGORITHMS_GIVEN)) {
        const given = withAlgorithms(algorithms);
        const asWritten = snapshotOfGenesis2(`epoch-2-snapshot-algorithms-${how}`, { commitProfiles: given });
        replay(`epoch-genesis-algorithms-${how}`, epochs, 'accepted', `A history started from a snapshot of the genesis of the second epoch giving its signature algorithms ${how === 'twice' ? 'with one of them twice' : 'out of their ordinal order'}, ${JSON.stringify(algorithms)}, in its commit and its epoch, the commit identified and signed over them as written, each once, in their ordinal order: taken, its head the genesis as written.`, `${B('11.1')}; ${B('10.5')}`,
               { steps: [ { op: 'fromSnapshot', document: asWritten }, atGenesis2 ] });
        const asGiven = snapshotOfGenesis2(`epoch-2-snapshot-algorithms-${how}-identified-as-given`, { commitProfiles: given, identifiedAsGiven: true });
        const givenId = commitIdOf({ ...without(genesis2, '@id'), profiles: given }, epochs.epoch.hash);
        if (givenId === genesis2['@id'])
            fail(`history-epochs: the algorithms ${how} do not change the identification of the genesis as given`);
        replay(`epoch-genesis-algorithms-${how}-identified-as-given`, epochs, 'refused', `A history started from a snapshot of the genesis of the second epoch giving its signature algorithms ${how === 'twice' ? 'with one of them twice' : 'out of their ordinal order'}, ${JSON.stringify(algorithms)}, the commit identified over them as given: it is identified over them as written. Identified so, it is taken.`, `${B('11.1')}; ${B('10.5')}`,
               { steps: [ { op: 'fromSnapshot', document: asGiven } ], control: asWritten,
                 reason: `Invalid commit of the snapshot: The commit identification '${givenId}' is not the one of its content, '${genesis2['@id']}'!` });
    }

    // What a snapshot says of its epoch, and its genesis of the profiles, read as both read them (11.1, 10.5).
    const snapshotRefused = (id, description, name, more, reason) =>
        replay(id, epochs, 'refused', `${description} As it is, it is taken.`, `${B('11.1')}; ${B('10.5')}`,
               { steps: [ { op: 'fromSnapshot', document: snapshotOfGenesis2(name, more) } ], control: snapshot2, reason });
    snapshotRefused('epoch-snapshot-epoch-0', 'A history started from a snapshot of the genesis of the second epoch, the snapshot naming its epoch as the epoch 0: epochs are numbered from 1 on.',
                    'epoch-2-snapshot-epoch-0', { epochOf: { epoch: 0, profiles: profilesOf2 } }, 'Invalid epoch of the snapshot: An epoch must be { epoch, profiles }, its number from 1 on!');
    snapshotRefused('epoch-snapshot-profile-unknown', "A history started from a snapshot of the genesis of the second epoch, the snapshot naming a profile 'extra' of its epoch: a server refuses profiles it can not calculate.",
                    'epoch-2-snapshot-profile-extra', { epochOf: { epoch: 2, profiles: { ...profilesOf2, extra: true } } }, "Invalid epoch of the snapshot: Unknown profile 'extra' of an epoch!");
    snapshotRefused('epoch-snapshot-property-unknown', "A history started from a snapshot of the genesis of the second epoch, the snapshot naming its epoch with a property 'comment' besides its number and profiles: an epoch names nothing else.",
                    'epoch-2-snapshot-epoch-comment', { epochOf: { epoch: 2, profiles: profilesOf2, comment: 'more' } }, "Invalid epoch of the snapshot: An epoch must not name the property 'comment'!");

    // The epoch of a snapshot naming the final checkpoint of the epoch before (10.5, 11.3): { epoch, checkpointId, eTags },
    // nothing else.
    const previousOf2           = epochs.epoch.previous;
    const snapshot2WithPrevious = snapshotOfGenesis2('epoch-2-snapshot-previous', { epochOf: { epoch: 2, profiles: profilesOf2, previous: previousOf2 } });
    // Without its epoch, the snapshot of the genesis of a later epoch is taken: its commit names the epoch and its profiles
    // itself, which identify it. One of a later commit is not: that one names the number of its epoch alone.
    S('A snapshot of the genesis of an epoch may leave `epoch` out: the genesis names its epoch and its profiles\nitself.', 'that a snapshot of a genesis may leave its epoch out, 11.3');
    S('A snapshot of a later commit of an epoch after the first one MUST be refused without it, as such a\ncommit names only the number of its epoch, not the profiles.', 'that a snapshot of a later commit may not, 11.3');
    const snapshot2WithoutEpoch = epochs.keepDocument('epoch-2-snapshot-without-epoch', without(JSON.parse(epochs.documents[snapshot2]), 'epoch'));
    replay('history-epoch-snapshot-without-epoch', epochs, 'accepted', 'A history started from a snapshot of the genesis of the second epoch that names no epoch: taken, its genesis names the epoch and its profiles itself.', `${B('11.3')}; ${B('10.5')}`,
           { steps: [ { op: 'fromSnapshot', document: snapshot2WithoutEpoch }, atGenesis2 ] });
    replay('epoch-snapshot-previous', epochs, 'accepted', 'A history started from a snapshot of the genesis of the second epoch, the snapshot naming with its epoch the final checkpoint of the epoch before: taken, its head the genesis.', `${B('11.3')}; ${B('10.5')}`,
           { steps: [ { op: 'fromSnapshot', document: snapshot2WithPrevious }, atGenesis2 ] });
    replay('epoch-snapshot-previous-property-unknown', epochs, 'refused', "A history started from a snapshot of the genesis of the second epoch, the snapshot naming the epoch before with a property 'comment' besides its number, final checkpoint and ETags: the epoch before names nothing else. As it is, it is taken.", `${B('11.3')}; ${B('10.5')}`,
           { steps: [ { op: 'fromSnapshot', document: snapshotOfGenesis2('epoch-2-snapshot-previous-comment', { epochOf: { epoch: 2, profiles: profilesOf2, previous: { ...previousOf2, comment: 'more' } } }) } ],
             control: snapshot2WithPrevious, reason: "Invalid epoch of the snapshot: The epoch before must not name the property 'comment'!" });
    snapshotRefused('epoch-genesis-profile-unknown', "A history started from a snapshot of the genesis of the second epoch, its commit naming a profile 'extra' of the epoch, identified and signed so: a server refuses profiles it can not calculate.",
                    'epoch-2-snapshot-genesis-profile-extra', { commitProfiles: { ...profilesOf2, extra: true }, epochOf: { epoch: 2, profiles: profilesOf2 }, identifiedAsGiven: true }, "Invalid commit of the snapshot: Invalid profiles of the epoch: Unknown profile 'extra' of an epoch!");
    snapshotRefused('epoch-genesis-canonicalization-unknown', "A history started from a snapshot of the genesis of the second epoch, its commit and its epoch naming the canonicalization 'styx-canonical-json-v2', the commit identified and signed so: a server refuses profiles it can not calculate.",
                    'epoch-2-snapshot-canonicalization-v2', { commitProfiles: { ...profilesOf2, canonicalization: 'styx-canonical-json-v2' }, identifiedAsGiven: true }, "Invalid commit of the snapshot: Invalid profiles of the epoch: The canonicalization of an epoch must be 'styx-canonical-json-v1', the one this implementation calculates!");

    // The snapshot naming another epoch than its genesis, other profiles than it, or an epoch before that is not the one
    // before (11.1, 11.3, 10.5).
    const ofItsEpoch = (epoch, head) => ({ reason:     id => ({ csharp: `The commit '${id}' is no commit of the epoch ${epoch} of the snapshot, with its profiles!`, typescript: `The genesis '${id}' of the snapshot is not one of its epoch ${epoch}!` }),
                                           headReason: id => ({ csharp: `The commit '${id}' is no commit of the epoch ${epoch} of the snapshot, with its profiles!`, typescript: head(id) }) });
    const otherSnapshot = (how, description, epochOf, more) =>
        epochVectors.push({ id: `epoch-snapshot-${how}`, description: `${description} As it is, it is taken.`, basis: `${B('11.1; 11.3')}; ${B('10.5')}`,
                            document: snapshotOfGenesis2(`epoch-2-snapshot-${how}`, { epochOf }), control: snapshot2, ...more });
    otherSnapshot('of-another-epoch', 'A snapshot of the genesis of the second epoch naming the third epoch as its own.',
                  { epoch: 3, profiles: profilesOf2 }, ofItsEpoch(3, id => `The root commit '${id}' does not match epoch 3!`));
    otherSnapshot('of-other-profiles', 'A snapshot of the genesis of the second epoch naming its epoch with Ed25519 alone, its commit with ES256 as well: the genesis names the profiles of its epoch.',
                  { epoch: 2, profiles: withAlgorithms([ 'Ed25519' ]) }, ofItsEpoch(2, id => `The genesis '${id}' does not match epoch 2!`));
    otherSnapshot('previous-not-before', 'A snapshot of the genesis of the second epoch naming a checkpoint of the epoch 3 as the final one of the epoch before.',
                  { epoch: 2, profiles: profilesOf2, previous: { ...previousOf2, epoch: 3 } }, { reason: 'The epoch before the epoch 2 is not the epoch 3!' });
    S('A server MUST refuse it unless its version leads to the\n`eTags` of the final checkpoint.', 'that the genesis of an epoch leads to the ETags of the final checkpoint before, 11.3');
    otherSnapshot('previous-other-etags', 'A snapshot of the genesis of the second epoch naming the final checkpoint of the first epoch with the ETags of the genesis of the first epoch: the version of the genesis leads to the ETags of the final checkpoint before.',
                  { epoch: 2, profiles: profilesOf2, previous: { ...previousOf2, eTags: genesis1.eTags } },
                  { reason: id => ({ csharp: `The genesis '${id}' of the epoch 2 does not have the ETags of the final checkpoint '${previousOf2['@id'] ?? previousOf2.checkpointId}' of the epoch before!`, typescript: `The genesis '${id}' of the snapshot is not one of its epoch 2!` }) });
    otherSnapshot('previous-profiles-of-the-first', 'A snapshot of the genesis of the second epoch giving the profiles of the epoch before, the first one, whose profiles are the default ones and never given.',
                  { epoch: 2, profiles: profilesOf2, previousProfiles: profiles('sha256', [ 'Ed25519' ]) },
                  { reason: 'The epoch before the epoch 2 is the first one, of the default profiles: they are not given!' });

    // The first checkpoint of the next epoch names the final checkpoint of the one before, as it is (11.3), and every
    // checkpoint its own epoch (10.1).
    const firstOf2       = (more = {}) => epochs.checkpoint({ createdAt: minute(3), signers: by(alphaParty, alphaES256), final: true, next: { epoch: 3, profiles: profiles('sha384', [ 'Ed25519' ]) }, ...more });
    const firstControl   = epochs.keep('epoch-2-checkpoint-0', firstOf2());
    const firstRefused   = (id, description, name, patch, reason) =>
        E.refused(id, `${description} Naming it as it is, it is taken.`, B('11.3'), name, firstOf2({ patch }), firstControl, { op: 'takeCheckpoint', ...reasonOf(reason) });
    const withPrevious   = (name, value) => checkpoint => ({ ...checkpoint, previous: { ...checkpoint.previous, [name]: value } });
    const withoutPrevious = checkpoint => without(checkpoint, 'previous');

    firstRefused('epoch-first-checkpoint-without-previous', 'The first checkpoint of the second epoch without the epoch before: it names the final checkpoint of the first epoch.',
                 'epoch-2-checkpoint-0-without-previous', withoutPrevious, `The first checkpoint of an epoch after the first one names the final checkpoint of the one before, no other checkpoint does: '${firstOf2({ patch: withoutPrevious })['@id']}'!`);
    firstRefused('epoch-first-checkpoint-previous-property-unknown', "The first checkpoint of the second epoch naming the epoch before with a property 'comment' besides its number, final checkpoint and ETags: the epoch before names nothing else.",
                 'epoch-2-checkpoint-0-previous-comment', withPrevious('comment', 'more'), "The epoch before must not name the property 'comment'!");
    firstRefused('epoch-first-checkpoint-previous-other-checkpoint', 'The first checkpoint of the second epoch naming another checkpoint of the first epoch as its final one.',
                 'epoch-2-checkpoint-0-previous-other-checkpoint', withPrevious('checkpointId', 'ab'.repeat(32)),
                 `The checkpoint names the final checkpoint '${'ab'.repeat(32)}' of the epoch before, but this epoch starts from '${finalControlId}'!`);
    firstRefused('epoch-first-checkpoint-previous-other-epoch', 'The first checkpoint of the second epoch naming the final checkpoint of the first epoch as one of the epoch 2.',
                 'epoch-2-checkpoint-0-previous-epoch-2', withPrevious('epoch', 2),
                 'of the epoch 2 names a checkpoint of the epoch 2, not of the one just before!');
    firstRefused('epoch-first-checkpoint-previous-other-etags', 'The first checkpoint of the second epoch naming the final checkpoint of the first epoch with the ETags of the genesis of the first epoch.',
                 'epoch-2-checkpoint-0-previous-other-etags', withPrevious('eTags', genesis1.eTags),
                 `The checkpoint names the final checkpoint '${finalControlId}' of the epoch before with other ETags than this epoch starts from!`);
    firstRefused('epoch-checkpoint-of-another-epoch', 'The first checkpoint of the second epoch naming the epoch 1 as its own, identified with SHA-512 as the second epoch is: a checkpoint is of the epoch it names, and one of the first epoch is identified with SHA-256.',
                 'epoch-2-checkpoint-0-of-epoch-1', checkpoint => ({ ...checkpoint, epoch: 1 }),
                 'of the first epoch is identified with SHA-256!');

    epochs.takeCheckpoint('epoch-2-checkpoint-0', firstOf2());
    const genesis3 = epochs.nextEpoch();

    // The commit of a snapshot is signed in algorithms of its epoch, as every commit taken later, anchored or not (WWCP_POI
    // b43ff1a): a snapshot of the genesis of the third epoch, of Ed25519 alone, its commit signed with Ed448, which the
    // first epoch took. Its signatures are no part of what identifies it, so that only the algorithm is refused.
    const snapshotOfGenesis3 = (name, key) => {
        const fields    = { role: 'roamingNetworkOperator', signer: leader.signer, signedAt: minute(3), algorithm: key.algorithm, keyId: key.id };
        const signature = { ...fields, value: key.sign(roleSignatureInput(CONTEXTS.commitSignature, fields, 'commit', commitAsSigned(genesis3))) };
        return epochs.keepDocument(name, { commit: { ...genesis3, signatures: [ signature ] }, roamingNetwork: epochs.head.content, epoch: { epoch: epochs.epoch.number, profiles: epochs.epoch.profiles } });
    };
    if (epochs.epoch.number !== 3 || epochs.epoch.profiles.signatureAlgorithms.join() !== 'Ed25519')
        fail('history-epochs: the third epoch is not one of Ed25519 alone');

    replay('epoch-snapshot-commit-algorithm-of-another-epoch', epochs, 'refused', 'A history started from a snapshot of the genesis of the third epoch, of Ed25519 alone, its commit signed with Ed448, which the first epoch took: the commit of a snapshot is signed in algorithms of its epoch, as every commit taken later. Signed with Ed25519, it is taken.', `${B('11.1')}; ${B('10.5')}`,
           { steps: [ { op: 'fromSnapshot', document: snapshotOfGenesis3('epoch-3-snapshot-Ed448', betaEd448) } ], control: snapshotOfGenesis3('epoch-3-snapshot', alphaParty),
             reason: `The signature algorithm 'Ed448' of a signature of the commit '${genesis3['@id']}' is not one of the epoch 3, Ed25519!` });

    // The first checkpoint of the third epoch: signed with the algorithms of either epoch, never with another one, though the
    // first epoch took it (csharp-review 14).
    const firstOfEpoch3 = epochs.checkpoint({ createdAt: minute(4), signers: by(alphaParty, alphaES256) });
    replay('epoch-first-checkpoint-algorithms-of-either', epochs, 'accepted', 'The first checkpoint of the third epoch, signed with ES256, an algorithm of the second epoch only, and Ed25519.', `${B('11.3')}; csharp-review 14`,
           { steps: epochs.steps({ op: 'takeCheckpoint', document: epochs.keep('epoch-3-checkpoint-0', firstOfEpoch3) }) });
    E.refused('epoch-first-checkpoint-algorithm-of-neither', 'The first checkpoint of the third epoch, signed with Ed448, which neither the second nor the third epoch accepts, though the first one did.', `${B('11.3')}; csharp-review 14`,
              'epoch-3-checkpoint-0-Ed448', epochs.checkpoint({ createdAt: minute(4), signers: by(alphaParty, betaEd448) }), 'epoch-3-checkpoint-0',
              { op: 'takeCheckpoint', reason: "is neither one of the epoch 3, Ed25519, nor of the epoch 2, ES256, Ed25519" });

    // The epoch before, as the first checkpoint of the third epoch names it, naming its context: the checkpoint is identified
    // and signed over it as WWCP_POI3 writes it, { epoch, checkpointId, eTags }, so that the context is passed over; over
    // the epoch before as given, it is refused (WWCP_POI.TS 1c6aaf9).
    const epochLinkContext = quoted('libs/WWCP_POI/WWCP_POI3/History/RoamingNetworkEpoch.cs', CONTEXT + 'epochLink/v1', 'the context of the epoch before');
    const withItsContext   = { '@context': epochLinkContext, ...epochs.epoch.previous };
    const firstAsWritten   = epochs.checkpoint({ createdAt: minute(4), signers: by(alphaParty, alphaES256), previousAs: withItsContext });
    const firstAsGiven     = epochs.checkpoint({ createdAt: minute(4), signers: by(alphaParty, alphaES256), previousAs: withItsContext, identifiedAsGiven: true });
    if (firstAsGiven['@id'] === firstAsWritten['@id'] || firstAsWritten['@id'] !== firstOfEpoch3['@id'])
        fail('history-epochs: the context of the epoch before is not passed over in the identification of the first checkpoint of the third epoch');
    E.refused('epoch-first-checkpoint-previous-identified-with-its-context', 'The first checkpoint of the third epoch, the epoch before naming its context, the checkpoint identified over it as given: it is identified over the epoch before as written, { epoch, checkpointId, eTags }, its context passed over.', `${B('11.3')}`,
              'epoch-3-checkpoint-0-previous-identified-with-its-context', firstAsGiven,
              epochs.keep('epoch-3-checkpoint-0-previous-with-its-context', firstAsWritten),
              { op: 'takeCheckpoint', reason: `The checkpoint identification '${firstAsGiven['@id']}' is not the one of its content, '${firstAsWritten['@id']}'!` });

    epochs.takeCheckpoint('epoch-3-checkpoint-0', firstOfEpoch3);

    // Every commit after the genesis of an epoch names it, is identified with its identification hash, and follows a
    // commit of it: commits of different epochs are never one another's (11.3, 11.1).
    const commitOf3      = (more = {}) => renamed({ en: 'Example of the third epoch' }, minute(5), more);
    const commitControl  = epochs.keep('epoch-3-commit-1', commitOf3());
    const commitRefused  = (id, description, basis, name, more, reason) =>
        E.refused(id, `${description} As it is, it is taken.`, basis, name, commitOf3(more), commitControl, reasonOf(reason));
    const withoutEpoch   = commit => without(commit, 'epoch');

    commitRefused('epoch-commit-without-epoch', 'A commit after the genesis of the third epoch not naming its epoch, identified with SHA-384 as the third epoch is: every commit after the genesis names its epoch, one naming none is of the first epoch, identified with SHA-256.', B('11.3'),
                  'epoch-3-commit-1-without-epoch', { commitPatch: withoutEpoch }, `The commit '${commitOf3({ commitPatch: withoutEpoch }).commit['@id']}' is not identified with the identification hash of its epoch!`);
    commitRefused('epoch-commit-of-another-epoch', 'A commit after the genesis of the third epoch naming the epoch 2.', B('11.3'),
                  'epoch-3-commit-1-of-epoch-2', { commitPatch: commit => ({ ...commit, epoch: 2 }) }, 'is one of the epoch 2, but this history is of the epoch 3!');
    commitRefused('epoch-commit-identified-with-another-hash', 'A commit of the third epoch, whose identification hash is SHA-384, identified with SHA-256.', B('11.1'),
                  'epoch-3-commit-1-sha256', { commitHash: 'sha256' }, 'identified with the same hash');
    commitRefused('epoch-commit-parent-of-another-epoch', 'A commit of the third epoch following the genesis of the second epoch, identified with SHA-512: a commit and its parents are of one epoch, identified with its hash.', B('11.3'),
                  'epoch-3-commit-1-after-genesis-2', { commitPatch: commit => ({ ...commit, parentIds: [ genesis2['@id'] ] }) }, 'identified with the same hash');

    epochVectors.push(
        { id: 'epoch-commit-signature-algorithm-of-another-epoch', description: 'A commit of the third epoch, of Ed25519 alone, signed with Ed448, which the first epoch took: every commit is signed in algorithms of its epoch. Signed with Ed25519, it is taken.', basis: B('11.1'),
          root: 'epoch-3-snapshot', document: epochs.keep('epoch-3-commit-1-signed-Ed448', epochs.resign(commitOf3(), by(betaEd448))), control: commitControl,
          reason: id => `The signature algorithm 'Ed448' of a signature of the commit '${id}' is not one of the epoch 3, Ed25519!`,
          headReason: id => ({ csharp: `The signature algorithm 'Ed448' of a signature of the commit '${id}' is not one of the epoch 3, Ed25519!`, typescript: `The signature algorithm 'Ed448' of a signature of the commit '${id}' is not allowed in epoch 3!` }) },
        { id: 'epoch-change-set-signature-algorithm-of-another-epoch', description: 'A commit of the third epoch, of Ed25519 alone, its change set signed by Beta with Ed448, which the first epoch took: every change set is signed in algorithms of the epoch. Signed with Ed25519, it is taken.', basis: B('11.1'),
          root: 'epoch-3-snapshot', document: epochs.keep('epoch-3-commit-1-change-set-Ed448', commitOf3({ signers: [ alphaParty, betaEd448 ] })), control: commitControl,
          reason: id => `The signature algorithm 'Ed448' of a signature of the change set of the commit '${id}' is not one of the epoch 3, Ed25519!`,
          headReason: id => ({ csharp: `The signature algorithm 'Ed448' of a signature of the change set of the commit '${id}' is not one of the epoch 3, Ed25519!`, typescript: `The signature algorithm 'Ed448' of the change set of '${id}' is not allowed in epoch 3!` }) });

    epochs.take('epoch-3-commit-1', commitOf3());
    {
        const later = { commit: JSON.parse(epochs.documents['epoch-3-commit-1']), roamingNetwork: epochs.head.content };
        epochVectors.push(
            { id: 'epoch-snapshot-of-a-later-commit-without-epoch', description: 'A snapshot of revision 1 of the third epoch that names no epoch: the commit names the number of its epoch, but not its profiles. Naming the epoch and its profiles, it is taken.',
              basis: `${B('11.3')}; ${B('10.5')}`, document: epochs.keepDocument('epoch-3-snapshot-commit-1-without-epoch', later),
              control: epochs.keepDocument('epoch-3-snapshot-commit-1', { ...later, epoch: { epoch: 3, profiles: epochs.epoch.profiles } }),
              reason:     id => ({ csharp: `The commit '${id}' is no commit of the epoch 1 of the snapshot, with its profiles!`, typescript: `The commit '${id}' is one of the epoch 3, but this history is of the epoch 1!` }),
              headReason: id => ({ csharp: `The commit '${id}' is no commit of the epoch 1 of the snapshot, with its profiles!`, typescript: `The root commit '${id}' does not match epoch 1!` }) });
    }

    epochs.keep('epoch-3-checkpoint-1', epochs.checkpoint({ createdAt: minute(6), signers: by(alphaParty) }));
    E.refused('epoch-later-checkpoint-algorithm-of-before', 'A later checkpoint of the third epoch, signed with ES256, an algorithm of the second epoch only: every checkpoint but the first is signed with the algorithms of its own epoch.', `${B('11.3')}; csharp-review 14`,
              'epoch-3-checkpoint-1-ES256', epochs.checkpoint({ createdAt: minute(6), signers: by(alphaES256) }), 'epoch-3-checkpoint-1',
              { op: 'takeCheckpoint', reason: "is not one of the epoch 3, Ed25519" });

    epochs.takeCheckpoint('epoch-3-checkpoint-1', epochs.checkpoint({ createdAt: minute(6), signers: by(alphaParty) }));
    E.accepted('epochs', 'Three epochs, each started from the final checkpoint of the one before, the third with a commit and two checkpoints.', `${B('11')}; csharp-review 14`);


    // =================================================================================================================
    //  history-anchored: what a server or client takes of another server, only anchored in the trust anchor (8.5, 10.5)
    // =================================================================================================================

    quoted(SPEC, '- **Anchored:** a server or client takes a history of another server, from a checkpoint or from a snapshot of the head,', 'the anchored start of 10.5');

    // Alpha holds a second signing key for the party, Beta one ending at 08:12, after it attested and signed; a signing key
    // of "Beta" no certificate names.
    const alphaSecond   = rnoSigning('Alpha, party 2', 'Alpha', [ 'party' ]);
    const betaEnding    = keyOf('Ed25519', seedOf('Beta, party, ending'), { notAfter: minute(12), holder: 'Beta', usages: [ 'party' ] });
    const uncertified   = rnoSigning('Beta, uncertified', 'Beta', [ 'party' ]);

    const anchored = generatedHistory('history-anchored',
                                      'The roaming network rn1 of DE*RNO, the quorum of Alpha and Beta, Alpha with a second signing key for the party, Beta with one ending at 08:12: DE*GEF added, its head attested and checkpointed, as another server gives them to whoever starts from it.',
                                      networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ], [ alphaSecond, alphaIdentity ], [ betaEnding, betaIdentity ] ])),
                                      leader);
    histories.push(anchored);

    anchored.take('commit-1', anchored.prepare({
        createdAt:    minute(1),
        description:  'DE*GEF',
        changes:      [ add('ChargingStationOperator', party('DE*GEF', { en: 'GraphDefined Charging Solutions' }, [ gefIdentity ], [ gefParty, gefInfrastructure ])) ],
        signers:      [ alphaParty, betaParty, gefIdentity ],
    }));

    const anchoredHead  = anchored.head;
    const rootOf        = (version) => version.commit.eTags.find(eTag => eTag[0] === 'effectiveTree');
    const parentVersion = anchoredHead.versions[0];

    /** An attestation of the head (8.5), signed by the given key at 08:10, valid for 15 minutes: of its commit and root, by DE*RNO. */
    const attestationBy = (key, { commit = anchoredHead.commit, eTag = rootOf(anchoredHead), role = 'roamingNetworkOperator', subject } = {}) => {
        const fields = { roamingNetworkId: 'rn1', commitId: commit['@id'], revision: commit.revision, eTag, role, signer: 'DE*RNO', signedAt: minute(10), validUntil: minute(25),
                         ...(subject === undefined ? {} : { subject }), algorithm: key.algorithm, keyId: key.id };
        return { ...fields, value: key.sign(attestationSignatureInput(fields)) };
    };

    // The node of DE*GEF in the tree of the head, as a subject attests it (8.5, Subject).
    const gefNode = mth(hashOf('sha256'), [ utf8(canonical(skeletonOf(byId(anchoredHead.content.chargingStationOperators, 'DE*GEF'), 'charging station operator', hashOf('sha256')))) ]).toString('hex');

    /** A snapshot of the head (8.5): the version, its commit, and the attestations given. */
    const headSnapshot = (name, attestations) =>
        anchored.keepDocument(name, { commit: anchoredHead.commit, roamingNetwork: anchoredHead.content, ...(attestations === undefined ? {} : { attestations }) });

    /** A snapshot of the checkpoint of the head (10.5), signed by the given signers at 08:02. */
    const checkpointBy       = (...signers) => anchored.checkpoint({ createdAt: minute(2), signers });
    const checkpointSnapshot = (name, checkpoint) => anchored.keepDocument(name, { commit: anchoredHead.commit, roamingNetwork: anchoredHead.content, checkpoint });

    const checkpoint0  = checkpointBy({ key: alphaParty }, { key: betaParty });

    const snapshots = {
        head:                    headSnapshot('snapshot-of-the-head',                   [ attestationBy(alphaParty), attestationBy(betaParty) ]),
        unattested:              headSnapshot('snapshot-of-the-head-unattested'),
        otherCommit:             headSnapshot('snapshot-of-the-head-other-commit',      [ attestationBy(alphaParty, { commit: parentVersion.commit }), attestationBy(betaParty, { commit: parentVersion.commit }) ]),
        otherRoot:               headSnapshot('snapshot-of-the-head-other-root',        [ attestationBy(alphaParty, { eTag: rootOf(parentVersion) }), attestationBy(betaParty, { eTag: rootOf(parentVersion) }) ]),
        keyEnding:               headSnapshot('snapshot-of-the-head-key-ending',        [ attestationBy(alphaParty), attestationBy(betaEnding) ]),
        uncertified:             headSnapshot('snapshot-of-the-head-uncertified-key',   [ attestationBy(alphaParty), attestationBy(uncertified) ]),
        oneHolder:               headSnapshot('snapshot-of-the-head-one-holder',        [ attestationBy(alphaParty), attestationBy(alphaSecond) ]),
        witness:                 headSnapshot('snapshot-of-the-head-witness',           [ attestationBy(alphaParty), attestationBy(betaParty, { role: 'witness' }) ]),
        subject:                 headSnapshot('snapshot-of-the-head-subject',           [ attestationBy(alphaParty), attestationBy(betaParty, { subject: { entityType: 'ChargingStationOperator', entityId: 'DE*GEF', digest: gefNode } }) ]),
        unreadable:              headSnapshot('snapshot-of-the-head-unreadable-attestation', [ attestationBy(alphaParty), attestationBy(betaParty), without(attestationBy(alphaSecond), 'signedAt') ]),
        attestationAsText:       headSnapshot('snapshot-of-the-head-attestation-as-text',    [ attestationBy(alphaParty), attestationBy(betaParty), canonical(attestationBy(alphaSecond)) ]),
        checkpoint:              checkpointSnapshot('snapshot-of-checkpoint-0',                  checkpoint0),
        checkpointWitnessed:     checkpointSnapshot('snapshot-of-checkpoint-0-witnessed',        checkpointBy({ key: alphaParty, role: 'witness' }, { key: betaParty, role: 'witness' })),
        checkpointUncertified:   checkpointSnapshot('snapshot-of-checkpoint-0-uncertified-key',  checkpointBy({ key: alphaParty }, { key: uncertified })),
        checkpointOneHolder:     checkpointSnapshot('snapshot-of-checkpoint-0-one-holder',       checkpointBy({ key: alphaParty }, { key: alphaSecond })),
        checkpointKeyEnding:     checkpointSnapshot('snapshot-of-checkpoint-0-key-ending',       checkpointBy({ key: alphaParty }, { key: betaEnding })),
    };

    anchored.takeCheckpoint('checkpoint-0', checkpoint0);
    replay('anchored-history', anchored, 'accepted', 'DE*GEF added to rn1, and the checkpoint of the head: the history the snapshots of anchoredSnapshots are of, taken as its server takes it.', B('4.1; 10.1'),
           { steps: anchored.steps(anchored.expectHead()) });

    /** A trust anchor of the quorum of Alpha and Beta (8.6), of rn1 or another roaming network. */
    const trustAnchorOf = (networkId = 'rn1') => canonical({ '@id': networkId, '@context': CONTEXT + 'trustAnchor/v2', urls: [ `https://hub.example/poi/RNs/${networkId}`, `https://mirror.example/poi/RNs/${networkId}` ],
                                                             keys: [ alphaIdentity.id, betaIdentity.id ], minConsensus: 2, name: { en: 'Example' } });

    const anchoredSnapshots = [];

    /**
     * A snapshot of the head or of a checkpoint another server gives, taken against a trust anchor at a point in time, or
     * refused; a refusal with its control, what it changes given otherwise, taken.
     */
    const anchoredSnapshot = (id, snapshot, expected, description, basis, { document, trustAnchor = trustAnchorOf(), at = minute(15), control, reason, reasons }) => {
        const vector = { id, description, basis, history: anchored.id, snapshot, commitAndCheckpointSignatures: 'unchecked', expected, document, trustAnchor, at };
        if (expected === 'refused') {
            vector.control = { document, trustAnchor, at, ...(control ?? fail(`${id}: a refusal without its control`)) };
            if (JSON.stringify(vector.control) === JSON.stringify({ document, trustAnchor, at }))
                fail(`${id}: the control is what is refused`);
        }
        anchoredSnapshots.push({ ...vector, ...(reason === undefined ? {} : { reason }), ...(reasons === undefined ? {} : { reasons }) });
    };

    const anchoredBasis = B('8.5, Trust; 10.5, Anchored');
    const toTheHead     = { document: snapshots.head };

    // Too few holders attest the root of the head, in the words both give.
    const headAttested  = (holders) => `Valid attestations of trusted keys of ${holders} ${holders === 1 ? 'holder' : 'holders'} attest the root ${rootOf(anchoredHead).join(':')} of the proof, not of 2!`;

    anchoredSnapshot('anchored-head',                       'head', 'accepted', 'A snapshot of the head with attestations of its root in the role of the roaming network operator, by the signing keys of Alpha and Beta, each certified by the identity key of its holder the trust anchor names; within the validity of the attestations.', anchoredBasis,
                     { document: snapshots.head });
    anchoredSnapshot('anchored-head-unattested',            'head', 'refused',  'A snapshot of the head without attestations: the keys of the operator a version names are public and prove nothing.', anchoredBasis,
                     { document: snapshots.unattested, control: toTheHead, reason: `No attestation of the head '${anchoredHead.commit['@id']}' of the roaming network 'rn1' is given!` });
    anchoredSnapshot('anchored-head-other-commit',          'head', 'refused',  'A snapshot of the head whose attestations name its root, but the commit and the revision of its parent.', anchoredBasis,
                     { document: snapshots.otherCommit, control: toTheHead, reason: headAttested(0) });
    anchoredSnapshot('anchored-head-other-root',            'head', 'refused',  'A snapshot of the head whose attestations name its commit, but the root of the version of its parent.', anchoredBasis,
                     { document: snapshots.otherRoot, control: toTheHead, reason: headAttested(0) });
    anchoredSnapshot('anchored-head-expired',               'head', 'refused',  'A minute after the attestations of the head ended (validUntil).', `${B('8.5, Validity')}; ${anchoredBasis}`,
                     { document: snapshots.head, at: minute(26), control: { at: minute(15) }, reason: headAttested(0) });
    anchoredSnapshot('anchored-head-not-yet-valid',         'head', 'refused',  'A minute before the attestations of the head were signed.', `${B('8.5, Validity')}; ${anchoredBasis}`,
                     { document: snapshots.head, at: minute(9), control: { at: minute(15) }, reason: headAttested(0) });
    anchoredSnapshot('anchored-head-key-ended',             'head', 'refused',  'The signing key of Beta ended (notAfter, 08:12) after it attested the head (08:10) and before the time checked, its attestation still valid; checked before it ended, the snapshot is taken.', `${B('8.5, Validity; 8.6')}; ${anchoredBasis}`,
                     { document: snapshots.keyEnding, control: { at: minute(11) }, reason: headAttested(1) });
    anchoredSnapshot('anchored-head-uncertified-key',       'head', 'refused',  'Beta attests the head with a signing key no certificate names, so no identity key the trust anchor names certifies it.', anchoredBasis,
                     { document: snapshots.uncertified, control: toTheHead, reason: headAttested(1) });
    anchoredSnapshot('anchored-head-one-holder',            'head', 'refused',  'Attested by the two signing keys of Alpha: one holder, where the trust anchor and the key statement take two.', anchoredBasis,
                     { document: snapshots.oneHolder, control: toTheHead, reason: headAttested(1) });
    anchoredSnapshot('anchored-head-role',                  'head', 'refused',  'Beta attests the head in the role of a witness: the roaming network operator attests its versions.', anchoredBasis,
                     { document: snapshots.witness, control: toTheHead, reason: headAttested(1) });
    anchoredSnapshot('anchored-head-subject',               'head', 'refused',  'Alpha attests the root of the head, Beta only the node of DE*GEF (a subject), which does not count for the head.', `${B('8.5, Subject')}; ${anchoredBasis}`,
                     { document: snapshots.subject, control: toTheHead, reason: headAttested(1) });
    anchoredSnapshot('anchored-head-other-network',         'head', 'refused',  'A trust anchor of another roaming network.', anchoredBasis,
                     { document: snapshots.head, trustAnchor: trustAnchorOf('rn2'), control: { trustAnchor: trustAnchorOf() }, reason: "The trust anchor is one of the roaming network 'rn2'!" });

    // The attestations of a snapshot are read as those of a proof (csharp-review 22): one that can not be read refuses it,
    // though Alpha and Beta attest its head beside it.
    quoted(SPEC, 'a snapshot whose `attestations` is not an array of attestations that can all be read is refused', 'the reading of the attestations of a snapshot of 8.5');
    anchoredSnapshot('anchored-head-unreadable-attestation', 'head', 'refused', 'A snapshot of the head attested by Alpha and Beta, and with a third attestation without its signedAt: an attestation that can not be read refuses the snapshot, as it refuses a proof.', `${B('8.5')}; ${anchoredBasis}; csharp-review 22`,
                     { document: snapshots.unreadable, control: toTheHead,
                       reason: 'Invalid attestation 2 of the snapshot: The signing timestamp must be written as yyyy-MM-ddTHH:mm:ss.fffZ!' });
    anchoredSnapshot('anchored-head-attestation-not-an-object', 'head', 'refused', 'A snapshot of the head attested by Alpha and Beta, and with a third attestation given as JSON text, not as an object.', `${B('8.5')}; ${anchoredBasis}; csharp-review 22`,
                     { document: snapshots.attestationAsText, control: toTheHead,
                       reason: 'Invalid attestation 2 of the snapshot: it must be a JSON object!' });

    const toTheCheckpoint = { document: snapshots.checkpoint };

    anchoredSnapshot('anchored-checkpoint',                 'checkpoint', 'accepted', 'A snapshot of the checkpoint of the head, signed in the role of the roaming network operator by the signing keys of Alpha and Beta, each certified by the identity key of its holder the trust anchor names.', anchoredBasis,
                     { document: snapshots.checkpoint });
    anchoredSnapshot('anchored-checkpoint-role',            'checkpoint', 'refused',  'A snapshot of the checkpoint of the head, Alpha and Beta signing it as witnesses only.', `${B('10.2')}; ${anchoredBasis}`,
                     { document: snapshots.checkpointWitnessed, control: toTheCheckpoint, reason: 'of 0 holders sign the checkpoint' });
    anchoredSnapshot('anchored-checkpoint-uncertified-key', 'checkpoint', 'refused',  'Beta signs the checkpoint with a signing key no certificate names.', anchoredBasis,
                     { document: snapshots.checkpointUncertified, control: toTheCheckpoint, reason: 'of 1 holder sign the checkpoint' });
    anchoredSnapshot('anchored-checkpoint-one-holder',      'checkpoint', 'refused',  'The checkpoint signed by the two signing keys of Alpha: one holder, where the trust anchor and the key statement take two.', anchoredBasis,
                     { document: snapshots.checkpointOneHolder, control: toTheCheckpoint, reason: 'of 1 holder sign the checkpoint' });
    anchoredSnapshot('anchored-checkpoint-key-ended',       'checkpoint', 'refused',  'The signing key of Beta ended (notAfter, 08:12) after it signed the checkpoint (08:02) and before the time checked; checked before it ended, the snapshot is taken.', `${B('8.6')}; ${anchoredBasis}`,
                     { document: snapshots.checkpointKeyEnding, control: { at: minute(11) }, reason: 'of 1 holder sign the checkpoint' });
    anchoredSnapshot('anchored-checkpoint-other-network',   'checkpoint', 'refused',  'A trust anchor of another roaming network.', anchoredBasis,
                     { document: snapshots.checkpoint, trustAnchor: trustAnchorOf('rn2'), control: { trustAnchor: trustAnchorOf() }, reason: "The trust anchor is one of the roaming network 'rn2'!" });

    // The signatures of a checkpoint that do not verify, or are not of a role the trust anchor requires, are left out and
    // refuse nothing (S39, WWCP_POI 399b7c8): nobody blocks a checkpoint by adding a signature. A key signing it twice in
    // one role, also at another time, counts once, and so does its holder (5.4, 10.2; WWCP_POI f7b8643).
    quoted(SPEC, 'left out and refuses nothing: so nobody blocks a checkpoint by adding a signature', 'what a server takes of the signatures of a checkpoint, S39');
    quoted(SPEC, 'a quorum counting each holder once', 'a signature twice of one key, 5.4');

    const signatureOf0 = (key, { signedAt = minute(2), role = 'roamingNetworkOperator', signer = leader.signer } = {}) => {
        const fields = { role, signer, signedAt, algorithm: key.algorithm, keyId: key.id };
        return { ...fields, value: key.sign(roleSignatureInput(CONTEXTS.checkpointSignature, fields, 'checkpoint', checkpointAsSigned(checkpoint0))) };
    };
    const signedOnly = (...signatures) => ({ ...without(checkpoint0, 'signatures'), signatures });

    anchor('the signatures of checkpoint-0 as signatureOf0 makes them', canonical([ signatureOf0(alphaParty), signatureOf0(betaParty) ]), canonical(checkpoint0.signatures));

    const notItsOwn = { ...signatureOf0(alphaSecond), value: signatureOf0(alphaParty).value };
    if (verifiesWith(alphaSecond.algorithm, alphaSecond.json.key, roleSignatureInput(CONTEXTS.checkpointSignature, notItsOwn, 'checkpoint', checkpointAsSigned(checkpoint0)), notItsOwn.value) === true)
        fail('history-anchored: the signature of the second signing key of Alpha that is not its own verifies');

    const witnessElsewhere = keyOf('Ed25519', seedOf('A witness another server trusts'));
    const besides = {
        invalid:       checkpointSnapshot('snapshot-of-checkpoint-0-invalid-signature-besides', signedOnly(signatureOf0(alphaParty), signatureOf0(betaParty), notItsOwn)),
        witness:       checkpointSnapshot('snapshot-of-checkpoint-0-witness-besides',           signedOnly(signatureOf0(alphaParty), signatureOf0(betaParty), signatureOf0(witnessElsewhere, { role: 'witness', signer: 'witness.example' }))),
        twice:         checkpointSnapshot('snapshot-of-checkpoint-0-one-key-twice',             signedOnly(signatureOf0(alphaParty), signatureOf0(alphaParty, { signedAt: minute(3) }))),
        twiceBesides:  checkpointSnapshot('snapshot-of-checkpoint-0-one-key-twice-besides',     signedOnly(signatureOf0(alphaParty), signatureOf0(alphaParty, { signedAt: minute(3) }), signatureOf0(betaParty))),
    };
    const S39_BASIS = `${B('10.2')}; ${anchoredBasis}`;

    anchoredSnapshot('anchored-checkpoint-invalid-signature-besides', 'checkpoint', 'accepted', 'A snapshot of the checkpoint of the head signed by Alpha and Beta in the role of the roaming network operator, and by the second signing key of Alpha with a value that is not its signature: a signature that does not verify is left out and refuses nothing (S39).', S39_BASIS,
                     { document: besides.invalid });
    anchoredSnapshot('anchored-checkpoint-witness-besides',           'checkpoint', 'accepted', 'A snapshot of the checkpoint of the head signed by Alpha and Beta in the role of the roaming network operator, and by a witness with a key the trust anchor does not know: a witness one server trusts and another one does not keeps no checkpoint from the other one (S39).', S39_BASIS,
                     { document: besides.witness });
    anchoredSnapshot('anchored-checkpoint-one-key-twice',             'checkpoint', 'refused',  'The checkpoint signed by the signing key of Alpha twice, at 08:02 and 08:03: a key signing twice in one role counts once, its holder once, where the trust anchor and the key statement take two.', `${B('5.4; 10.2')}; ${anchoredBasis}`,
                     { document: besides.twice, control: toTheCheckpoint, reason: 'of 1 holder sign the checkpoint' });
    anchoredSnapshot('anchored-checkpoint-one-key-twice-besides',     'checkpoint', 'accepted', 'The checkpoint signed by the signing key of Alpha twice, at 08:02 and 08:03, and by Beta: the second signature of a key in its role adds nothing, and refuses nothing.', `${B('5.4; 10.2')}; ${anchoredBasis}`,
                     { document: besides.twiceBesides });


    // =================================================================================================================
    //  history-quorum-head: conflicting tips and quorum-anchored head selection (5.3, 7, 8.5)
    // =================================================================================================================

    quoted(SPEC, '**Conflicting tips and quorum-anchored head selection.**', 'quorum-anchored head selection of 5.3');

    const qhLeader    = { key: alphaParty, role: 'leader', signer: 'hub-1' };
    const betaTariffsKey = rnoSigning('Beta, tariffs, quorum-head', 'Beta', [ 'tariffs' ]);
    const qhHistory   = generatedHistory(
                            'history-quorum-head',
                            'Conflicting branches on rn1 (2-of-2 quorum of Alpha and Beta): branch A at revision 2..3 vs conflicting branch B at revision 2..4, exercising quorum-anchored head selection across RNO root attestations, RNO commit signatures, and RNO checkpoint signatures.',
                            networkOf(rnoOf([
                                [ alphaParty,     alphaIdentity ],
                                [ betaParty,      betaIdentity  ],
                                [ alphaSecond,    alphaIdentity ],
                                [ betaEnding,     betaIdentity  ],
                                [ betaTariffsKey, betaIdentity  ],
                            ])),
                            qhLeader
                        );
    histories.push(qhHistory);

    const signRoleOnCommit = (commit, signers, signedAt) => ({
        ...without(commit, 'signatures'),
        signatures: signers.map(({ key, role = 'roamingNetworkOperator', signer = 'DE*RNO' }) => {
            const signature = { role, signer, signedAt, algorithm: key.algorithm, keyId: key.id };
            return { ...signature, value: key.sign(roleSignatureInput(CONTEXTS.commitSignature, signature, 'commit', commitAsSigned(commit))) };
        }),
    });

    const makeBranchCommit = (parentPrepared, { createdAt, description: what, changes, signers, commitSigners = [ qhLeader ] }) => {
        const before      = parentPrepared.content;
        const after       = checkEffective(applied(before, changes, createdAt));
        const changeSet   = {
            roamingNetworkId:  'rn1',
            createdAt,
            description:       { en: what },
            changes,
            beforeETags:       eTagsOf(before).slice(0, 2),
            afterETags:        eTagsOf(after).slice(0, 2),
        };
        const changeSetId = changeSetIdOf(changeSet);
        const signedCS    = { '@id': changeSetId, ...changeSet };
        const rawCommit   = {
            roamingNetworkId:  'rn1',
            revision:          parentPrepared.commit.revision + 1,
            eTags:             eTagsOf(after),
            parentIds:         [ parentPrepared.commit['@id'] ],
            changeSet: {
                ...signedCS,
                signatures: signers.map(key => ({
                    algorithm:  key.algorithm,
                    keyId:      key.id,
                    value:      key.sign(changeSetSignatureInput(signedCS, { algorithm: key.algorithm, keyId: key.id })),
                })),
            },
        };
        const identified  = { '@id': commitIdOf(rawCommit, 'sha256'), ...rawCommit };
        return {
            commit:   signRoleOnCommit(identified, commitSigners, createdAt),
            content:  after,
        };
    };

    const qhGenesis = { commit: JSON.parse(qhHistory.documents.genesis).commit, content: JSON.parse(qhHistory.documents.genesis).roamingNetwork };
    const qhCommit1 = makeBranchCommit(qhGenesis, {
        createdAt:    minute(1),
        description:  'Add DE*GEF',
        changes:      [ add('ChargingStationOperator', party('DE*GEF', { en: 'GraphDefined Charging Solutions' }, [ gefIdentity ], [ gefParty, gefInfrastructure ])) ],
        signers:      [ alphaParty, betaParty, gefIdentity ],
    });
    const qhCommit1RnoSigned = {
        ...qhCommit1,
        commit: signRoleOnCommit(qhCommit1.commit, [ { key: alphaParty }, { key: betaParty } ], minute(1)),
    };

    const qhBranchA2 = makeBranchCommit(qhCommit1, {
        createdAt:    minute(2),
        description:  'Canonical DE*GEF dataSource',
        changes:      [ update('ChargingStationOperator', 'DE*GEF', 'dataSource', null, 'https://canonical.example/poi') ],
        signers:      [ gefParty ],
    });
    const qhBranchA2RnoSigned = {
        ...qhBranchA2,
        commit: signRoleOnCommit(qhBranchA2.commit, [ { key: alphaParty }, { key: betaParty } ], minute(2)),
    };
    const qhBranchA3 = makeBranchCommit(qhBranchA2, {
        createdAt:    minute(3),
        description:  'Canonical DE*GEF homepage on top of branch A',
        changes:      [ update('ChargingStationOperator', 'DE*GEF', 'homepage', null, 'https://canonical.example') ],
        signers:      [ gefParty ],
    });

    const qhBranchB2 = makeBranchCommit(qhCommit1, {
        createdAt:    minute(2),
        description:  'Conflicting DE*GEF dataSource v1',
        changes:      [ update('ChargingStationOperator', 'DE*GEF', 'dataSource', null, 'https://rogue.example/poi/v1') ],
        signers:      [ gefParty ],
    });
    const qhBranchB3 = makeBranchCommit(qhBranchB2, {
        createdAt:    minute(3),
        description:  'Conflicting DE*GEF dataSource v2',
        changes:      [ update('ChargingStationOperator', 'DE*GEF', 'dataSource', 'https://rogue.example/poi/v1', 'https://rogue.example/poi/v2') ],
        signers:      [ gefParty ],
    });
    const qhBranchB4 = makeBranchCommit(qhBranchB3, {
        createdAt:    minute(4),
        description:  'Conflicting DE*GEF dataSource v3',
        changes:      [ update('ChargingStationOperator', 'DE*GEF', 'dataSource', 'https://rogue.example/poi/v2', 'https://rogue.example/poi/v3') ],
        signers:      [ gefParty ],
    });

    qhHistory.keep('commit-1',            qhCommit1);
    qhHistory.keep('commit-1-rno-signed', qhCommit1RnoSigned);
    qhHistory.keep('branch-a-2',          qhBranchA2);
    qhHistory.keep('branch-a-2-rno',      qhBranchA2RnoSigned);
    qhHistory.keep('branch-a-3',          qhBranchA3);
    qhHistory.keep('branch-b-2',          qhBranchB2);
    qhHistory.keep('branch-b-3',          qhBranchB3);
    qhHistory.keep('branch-b-4',          qhBranchB4);

    // A signature that does not verify, well formed: the value Beta's key gave another input (signed a minute later),
    // in place of its own. Taken unchecked, as every signature of these vectors, it must not count for the quorum.
    const forgedSecond = (signatures, other) => signatures.map((signature, index) => index === 1 ? { ...signature, value: other[1].value } : signature);
    qhHistory.keepDocument('branch-a-2-rno-forged', {
        ...qhBranchA2RnoSigned.commit,
        signatures: forgedSecond(qhBranchA2RnoSigned.commit.signatures,
                                 signRoleOnCommit(qhBranchA2.commit, [ { key: alphaParty }, { key: betaParty } ], minute(3)).signatures),
    });

    // Commit 1 with the signatures of its change set in another order, its RNO commit signatures as they were: the @id of
    // a commit is not of the signatures of its change set, a commit signature naming none (commitSignature/v1) is, in
    // their order (5.4). Two servers that gathered the same signatures in another order refused each other's commit
    // signatures (WWCP_POI 2702c2a, 572ce9d).
    quoted(SPEC, 'not naming them (`commitSignature/v1`) covers every signature of the change set in the order the commit holds them,', 'that a commit signature naming none covers the signatures of the change set in their order, 5.4');
    const csSignatures = qhCommit1RnoSigned.commit.changeSet.signatures;
    if (csSignatures.length < 3)
        fail('history-quorum-head: commit 1 has fewer than three signatures of its change set');
    const qhCommit1Reordered = {
        ...qhCommit1RnoSigned.commit,
        changeSet: { ...qhCommit1RnoSigned.commit.changeSet, signatures: [ csSignatures[0], ...csSignatures.slice(1).reverse() ] },
    };
    if (commitIdOf(qhCommit1Reordered, 'sha256') !== qhCommit1RnoSigned.commit['@id'])
        fail('history-quorum-head: commit 1 with the signatures of its change set reordered is identified anew');
    qhHistory.keepDocument('commit-1-rno-reordered', qhCommit1Reordered);

    // commitSignature/v2 on commit 1: naming the 3 change-set signatures explicitly survives changeSet.signatures reordering,
    // whereas naming only [Alpha, Beta] (omitting DE*GEF) on an unanchored root snapshot where `before` is not held does not
    // count toward RNO quorum.
    const signRoleOnCommitV2 = (commit, signers, signedAt, changeSetSignatures) => ({
        ...commit,
        signatures: signers.map(({ key, role = 'roamingNetworkOperator', signer = 'DE*RNO' }) => {
            const sig = { role, signer, signedAt, algorithm: key.algorithm, keyId: key.id, changeSetSignatures };
            return { ...sig, value: key.sign(commitSignatureInput(sig, commit)) };
        }),
    });
    const qhCommit1V2Signed = signRoleOnCommitV2(qhCommit1.commit, [ { key: alphaParty }, { key: betaParty } ], minute(1), csSignatures.map(s => s.keyId));
    const qhCommit1V2Reordered = {
        ...qhCommit1V2Signed,
        changeSet: { ...qhCommit1V2Signed.changeSet, signatures: [ csSignatures[0], ...csSignatures.slice(1).reverse() ] },
    };
    qhHistory.keepDocument('commit-1-rno-v2-reordered', qhCommit1V2Reordered);

    const qhCommit1V2Partial = signRoleOnCommitV2(qhCommit1.commit, [ { key: alphaParty }, { key: betaParty } ], minute(1), [ alphaParty.id, betaParty.id ]);
    qhHistory.keepDocument('root-commit-1-rno-v2-partial', { commit: qhCommit1V2Partial, roamingNetwork: qhCommit1.content });

    // Commit 1 with a fourth signature of its change set, by the key of Beta for tariffs, which may not sign the addition
    // of a party (4.1): a signature besides those of the owners refuses nothing. Its RNO commitSignature/v2 signatures name
    // the three that suffice, without it - over the genesis, the version the change set applies to, held here: they count.
    // The @id of a commit is not of the signatures of its change set, so it is commit 1 still.
    const qhCommit1WithTariffs = {
        ...qhCommit1.commit,
        changeSet: {
            ...qhCommit1.commit.changeSet,
            signatures: [ ...csSignatures, { algorithm: betaTariffsKey.algorithm, keyId: betaTariffsKey.id,
                                             value: betaTariffsKey.sign(changeSetSignatureInput(qhCommit1.commit.changeSet, { algorithm: betaTariffsKey.algorithm, keyId: betaTariffsKey.id })) } ],
        },
    };
    if (commitIdOf(qhCommit1WithTariffs, 'sha256') !== qhCommit1.commit['@id'])
        fail('history-quorum-head: commit 1 with a fourth signature of its change set is identified anew');
    qhHistory.keepDocument('commit-1-rno-v2-sufficing', signRoleOnCommitV2(qhCommit1WithTariffs, [ { key: alphaParty }, { key: betaParty } ], minute(1), csSignatures.map(s => s.keyId)));

    // Checkpoint on branch-a-2 signed by Alpha and Beta in role roamingNetworkOperator.
    const qhCheckpointCommits = [ qhGenesis.commit, qhCommit1.commit, qhBranchA2.commit ]
        .sort((l, r) => l.revision - r.revision || (l['@id'] < r['@id'] ? -1 : 1));
    const qhCheckpointContent = {
        roamingNetworkId:  'rn1',
        epoch:             1,
        sequence:          0,
        commitId:          qhBranchA2.commit['@id'],
        revision:          qhBranchA2.commit.revision,
        eTags:             qhBranchA2.commit.eTags,
        commits:           { '@merkleRoot': mth(hashOf('sha256'), qhCheckpointCommits.map(commitLeafOf)).toString('hex'), '@size': qhCheckpointCommits.length },
        createdAt:         minute(5),
    };
    const qhCheckpointIdentified = { '@id': checkpointIdOf(qhCheckpointContent, 'sha256'), ...qhCheckpointContent };
    const qhCheckpointSignatures = (signedAt) => [ alphaParty, betaParty ].map(key => {
        const sig = { role: 'roamingNetworkOperator', signer: 'DE*RNO', signedAt, algorithm: key.algorithm, keyId: key.id };
        return { ...sig, value: key.sign(roleSignatureInput(CONTEXTS.checkpointSignature, sig, 'checkpoint', checkpointAsSigned(qhCheckpointIdentified))) };
    });
    const qhCheckpointBranchA2 = { ...qhCheckpointIdentified, signatures: qhCheckpointSignatures(minute(5)) };
    qhHistory.keep('checkpoint-branch-a-2', qhCheckpointBranchA2);
    qhHistory.keepDocument('checkpoint-branch-a-2-forged', { ...qhCheckpointIdentified, signatures: forgedSecond(qhCheckpointSignatures(minute(5)), qhCheckpointSignatures(minute(6))) });

    const qhAttest = (key, prepared, { signedAt = minute(10), validUntil = minute(25), role = 'roamingNetworkOperator' } = {}) => {
        const fields = {
            roamingNetworkId:  'rn1',
            commitId:          prepared.commit['@id'],
            revision:          prepared.commit.revision,
            eTag:              prepared.commit.eTags.find(eTag => eTag[0] === 'effectiveTree'),
            role,
            signer:            'DE*RNO',
            signedAt,
            validUntil,
            algorithm:         key.algorithm,
            keyId:             key.id,
        };
        return { ...fields, value: key.sign(attestationSignatureInput(fields)) };
    };

    const qhAttestDoc = (name, list) => qhHistory.keepDocument(name, list);
    qhAttestDoc('attest-a2-quorum',        [ qhAttest(alphaParty, qhBranchA2), qhAttest(betaParty,      qhBranchA2) ]);
    qhAttestDoc('attest-a2-alpha-only',    [ qhAttest(alphaParty, qhBranchA2) ]);
    qhAttestDoc('attest-a2-one-holder',    [ qhAttest(alphaParty, qhBranchA2), qhAttest(alphaSecond,    qhBranchA2) ]);
    qhAttestDoc('attest-a2-wrong-usage',   [ qhAttest(alphaParty, qhBranchA2), qhAttest(betaTariffsKey, qhBranchA2) ]);
    qhAttestDoc('attest-a2-witness-role',  [ qhAttest(alphaParty, qhBranchA2), qhAttest(betaParty,      qhBranchA2, { role: 'witness' }) ]);
    qhAttestDoc('attest-a2-key-ending',    [ qhAttest(alphaParty, qhBranchA2), qhAttest(betaEnding,     qhBranchA2) ]);
    qhAttestDoc('attest-a2-forged',        forgedSecond([ qhAttest(alphaParty, qhBranchA2), qhAttest(betaParty, qhBranchA2) ],
                                                        [ qhAttest(alphaParty, qhBranchA2), qhAttest(betaParty, qhBranchA2, { signedAt: minute(11) }) ]));

    const idA2 = qhBranchA2.commit['@id'];
    const idA3 = qhBranchA3.commit['@id'];
    const idB2 = qhBranchB2.commit['@id'];
    const idB4 = qhBranchB4.commit['@id'];
    const [ firstRev2, secondRev2 ] = idA2 < idB2 ? [ idA2, idB2 ] : [ idB2, idA2 ];

    const headSelections = [];
    const headSelection = (id, description, basis, { history = qhHistory, root = 'genesis', commits, checkpoints = [], attestations, at = minute(15), tips, deviates }) => {
        const head = tips[0];
        headSelections.push({
            id,
            description,
            basis,
            history:       history.id,
            expected:      'accepted',
            root,
            commits,
            ...(checkpoints.length === 0 ? {} : { checkpoints }),
            ...(attestations === undefined ? {} : { attestations }),
            at,
            result: {
                headCommitId:                head.commitId,
                headRevision:                head.revision,
                headQuorumAnchoredRevision:  head.quorumAnchoredRevision,
                tips,
            },
            ...(deviates === undefined ? {} : deviation(deviates)),
        });
    };

    const qhBasis = B('5.3, Conflicting tips and quorum-anchored head selection; 7; 8.5');
    const forkAB4 = [ 'commit-1', 'branch-a-2', 'branch-b-2', 'branch-b-3', 'branch-b-4' ];

    headSelection('head-selection-unquorumed-higher-revision',
                  'Conflicting unquorumed branches (revision 2 vs revision 4): with quorumAnchoredRevision null on both tips, pure canonical commit order picks higher revision 4.',
                  qhBasis,
                  { commits: forkAB4,
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-unquorumed-equal-revision-ordinal-id',
                  'Conflicting unquorumed branches of equal revision 2: canonical commit order breaks ties by lexicographically lower commit @id.',
                  qhBasis,
                  { commits: [ 'commit-1', 'branch-a-2', 'branch-b-2' ],
                    tips: [
                        { commitId: firstRev2,  revision: 2, quorumAnchoredRevision: null },
                        { commitId: secondRev2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-attested-quorum-beats-higher-revision',
                  'Branch A at revision 2 attested by the 2-of-2 RNO quorum (Alpha and Beta) outranks an unquorumed conflicting branch B pushed to revision 4.',
                  qhBasis,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-quorum',
                    tips: [
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-commit-signatures-quorum-permanent',
                  'Branch A at revision 2 carrying 2-of-2 roamingNetworkOperator commit signatures outranks an unquorumed conflicting branch B at revision 4 permanently, without short-lived attestations.',
                  qhBasis,
                  { commits: [ 'commit-1', 'branch-a-2-rno', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    at:      minute(120),
                    tips: [
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-checkpoint-quorum-beats-higher-revision',
                  'Branch A at revision 2 backed by a checkpoint signed by 2-of-2 RNO holders outranks an unquorumed conflicting branch B at revision 4.',
                  `${qhBasis}; ${B('10.2')}`,
                  { commits:     forkAB4,
                    checkpoints: [ 'checkpoint-branch-a-2' ],
                    at:          minute(120),
                    tips: [
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-descendant-inherits-quorum-anchor',
                  'Unattested revision 3 on branch A inherits quorumAnchoredRevision 2 from attested revision 2, beating conflicting revision 4 whose highest quorum-backed ancestor is revision 1.',
                  qhBasis,
                  { commits:      [ 'commit-1-rno-signed', 'branch-a-2', 'branch-a-3', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    attestations: 'attest-a2-quorum',
                    tips: [
                        { commitId: idA3, revision: 3, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: 1 },
                    ] });

    headSelection('head-selection-reordered-changeSet-signatures-not-quorum',
                  'Revision 1 with the 2-of-2 roamingNetworkOperator commit signatures of head-selection-descendant-inherits-quorum-anchor, the signatures of its change set in another order: its @id stays, but a commit signature signs the signatures of the change set in their order, so neither verifies and conflicting revision 4 has no quorum-backed ancestor.',
                  `${B('5.4')}; ${qhBasis}`,
                  { commits:      [ 'commit-1-rno-reordered', 'branch-a-2', 'branch-a-3', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    attestations: 'attest-a2-quorum',
                    tips: [
                        { commitId: idA3, revision: 3, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-single-holder-not-quorum',
                  'A root attestation by Alpha alone (1 of 2 required holders) does not establish RNO quorum, so conflicting revision 4 still leads.',
                  qhBasis,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-alpha-only',
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-two-keys-same-holder-not-quorum',
                  'Two certified signing keys belonging to the same holder Alpha count as 1 holder (< minConsensus 2), so conflicting revision 4 still leads.',
                  `${B('4.1')}; ${qhBasis}`,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-one-holder',
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-wrong-usage-key-not-quorum',
                  'Beta signing an attestation with a key restricted to usage "tariffs" (lacking "party") does not count toward RNO quorum.',
                  `${B('4.1')}; ${qhBasis}`,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-wrong-usage',
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-witness-role-not-quorum',
                  'Beta attesting in role "witness" rather than "roamingNetworkOperator" does not count toward RNO quorum.',
                  qhBasis,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-witness-role',
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-expired-attestation-reverts',
                  'Once the RNO root attestations of branch A expire (at 08:26 > validUntil 08:25), quorumAnchoredRevision reverts to null unless renewed or checkpointed.',
                  `${B('8.5, Validity')}; ${qhBasis}`,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-quorum',
                    at:           minute(26),
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-expired-signing-key-not-quorum',
                  'Beta attesting at 08:10 with a signing key whose notAfter is 08:12 no longer counts at 08:15, even though the attestation validUntil is 08:25.',
                  `${B('8.5, Validity; 8.6')}; ${qhBasis}`,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-key-ending',
                    at:           minute(15),
                    tips: [
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
                    ] });

    // Beta's signature does not verify: Alpha alone, 1 of 2 holders, as in head-selection-single-holder-not-quorum. Each
    // the counterpart of a vector whose quorum holds with Beta's own signature.
    const unquorumed = [
        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
        { commitId: idA2, revision: 2, quorumAnchoredRevision: null },
    ];

    headSelection('head-selection-forged-attestation-not-quorum',
                  'A root attestation of Beta whose signature does not verify (the value of another attestation of its key) does not count toward RNO quorum, so conflicting revision 4 still leads.',
                  `${B('8.5')}; ${qhBasis}`,
                  { commits:      forkAB4,
                    attestations: 'attest-a2-forged',
                    tips:         unquorumed });

    headSelection('head-selection-forged-commit-signature-not-quorum',
                  'A roamingNetworkOperator commit signature of Beta that does not verify (the value of another signature of its key) does not count toward RNO quorum, so conflicting revision 4 still leads.',
                  qhBasis,
                  { commits: [ 'commit-1', 'branch-a-2-rno-forged', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    at:      minute(120),
                    tips:    unquorumed });

    headSelection('head-selection-forged-checkpoint-signature-not-quorum',
                  'A roamingNetworkOperator checkpoint signature of Beta that does not verify (the value of another signature of its key) does not count toward RNO quorum, so conflicting revision 4 still leads.',
                  `${qhBasis}; ${B('10.2')}`,
                  { commits:     forkAB4,
                    checkpoints: [ 'checkpoint-branch-a-2-forged' ],
                    at:          minute(120),
                    tips:        unquorumed });

    headSelection('head-selection-v2-reordered-changeSet-signatures-quorum',
                  'Revision 1 carrying 2-of-2 roamingNetworkOperator commitSignature/v2 signatures naming all 3 change-set signatures keeps RNO quorum even when changeSet.signatures are reordered.',
                  `${B('5.4')}; ${qhBasis}`,
                  { commits:      [ 'commit-1-rno-v2-reordered', 'branch-a-2', 'branch-a-3', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    attestations: 'attest-a2-quorum',
                    tips: [
                        { commitId: idA3, revision: 3, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: 1 },
                    ] });

    headSelection('head-selection-v2-unheld-base-partial-coverage-not-quorum',
                  'Starting from a snapshot at revision 1 whose 2-of-2 RNO commitSignature/v2 signatures cover [Alpha, Beta] without DE*GEF (while genesis before is not held): partial coverage without the parent version does not establish RNO quorum.',
                  `${B('5.4')}; ${qhBasis}`,
                  { root:         'root-commit-1-rno-v2-partial',
                    commits:      [ 'branch-a-2', 'branch-a-3', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    attestations: 'attest-a2-quorum',
                    tips: [
                        { commitId: idA3, revision: 3, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });

    headSelection('head-selection-v2-held-base-sufficing-coverage-quorum',
                  'Revision 1 whose change set Beta signed besides with its key for tariffs, which may not sign the addition of a party; its 2-of-2 RNO commitSignature/v2 signatures name the three signatures that suffice, without that one, over the genesis held here: partial coverage that suffices establishes RNO quorum.',
                  `${B('4.1; 5.4')}; ${qhBasis}`,
                  { commits:      [ 'commit-1-rno-v2-sufficing', 'branch-a-2', 'branch-a-3', 'branch-b-2', 'branch-b-3', 'branch-b-4' ],
                    attestations: 'attest-a2-quorum',
                    tips: [
                        { commitId: idA3, revision: 3, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: 1 },
                    ] });

    // What a history does not take is refused, as a replay and as a head selection of the same documents: the commits of a
    // branching DAG (5.2, 5.3), and the checkpoints of it (10.1). A head selection refused refuses what `control` gives
    // otherwise: its `root`, `commits`, `checkpoints`.
    const headRefused = (id, description, basis, { history = qhHistory, root = 'genesis', commits = [], checkpoints = [], at = minute(15), control, reason, deviates }) =>
        headSelections.push({
            id:        `head-selection-${id}`,
            description,
            basis:     `${basis}; ${B('5.3, Conflicting tips and quorum-anchored head selection')}`,
            history:   history.id,
            expected:  'refused',
            root,
            commits,
            ...(checkpoints.length === 0 ? {} : { checkpoints }),
            at,
            control,
            ...(deviates === undefined ? {} : deviation(deviates)),
            ...reasonOf(reason),
        });

    /** The document refused after the given commits and checkpoints, by a history and by a head selection, `control` taken in its place. */
    const refusedAfter = (id, description, basis, { history = qhHistory, root = 'genesis', op = 'append', commits = [], checkpoints = [], document, control, reason, headReason = reason, replayed = true, deviates, headDeviates = deviates }) => {
        const refusedFor = (why) => typeof why === 'function' ? why(JSON.parse(history.documents[document])['@id']) : why;
        const steps = [ { op: 'fromSnapshot', document: root }, ...commits.map(name => ({ op: 'append', document: name })), ...checkpoints.map(name => ({ op: 'takeCheckpoint', document: name })) ];
        if (replayed)
            replay(`history-${id}`, history, 'refused', description, basis, { steps: [ ...steps, { op, document } ], control, ...(deviates === undefined ? {} : deviation(deviates)), ...reasonOf(refusedFor(reason)) });
        if (op === 'append')
            headRefused(id, description, basis, { history, root, commits: [ ...commits, document ], control: { commits: [ ...commits, control ] }, reason: refusedFor(headReason), deviates: headDeviates });
        else
            headRefused(id, description, basis, { history, root, commits, checkpoints: [ ...checkpoints, document ], control: { checkpoints: [ ...checkpoints, control ] }, reason: refusedFor(headReason), deviates: headDeviates });
    };

    // A commit made otherwise: what `changeSet` changes of its change set identified and signed so, what `commit` changes of
    // the commit identified, with `hash`, and signed so. Only what is changed is wrong with it.
    const qhRemade = (name, prepared, { changeSet, commit: change = (commit) => commit, hash = 'sha256', signers = [ gefParty ] }) => {
        let raw = without(prepared.commit, '@id', 'signatures');
        if (changeSet !== undefined) {
            const content = changeSet(copyOf(without(raw.changeSet, '@id', 'signatures')));
            const signed  = { '@id': changeSetIdOf(content), ...content };
            raw = { ...raw, changeSet: { ...signed, signatures: signers.map(key => ({ algorithm: key.algorithm, keyId: key.id, value: key.sign(changeSetSignatureInput(signed, { algorithm: key.algorithm, keyId: key.id })) })) } };
        }
        const made = change(copyOf(raw));
        if (canonical(made) === canonical(without(prepared.commit, '@id', 'signatures')) && hash === 'sha256')
            fail(`history-quorum-head: ${name} is made as it was`);
        return qhHistory.keepDocument(name, signRoleOnCommit({ '@id': commitIdOf(made, hash), ...made }, [ qhLeader ], prepared.commit.changeSet.createdAt));
    };
    const unknownId = 'ab'.repeat(32);

    refusedAfter('commit-parent-unknown', 'A commit of revision 2 following a commit the history does not hold: refused, the commits before it are to be taken first. Following revision 1, it is taken.', B('5.2; 5.5'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-parent-unknown', qhBranchA2, { commit: commit => ({ ...commit, parentIds: [ unknownId ] }) }), control: 'branch-a-2', reason: id => `The parent '${unknownId}' of the commit '${id}' is unknown here!`, headReason: id => ({ csharp: `The parent '${unknownId}' of the commit '${id}' is unknown here!`, typescript: `The parent commit '${unknownId}' of '${id}' is unknown!` }) });
    refusedAfter('commit-revision-skipped', 'A commit following revision 1 naming the revision 3: its revision is one more than the one of its parent. Of revision 2, it is taken.', B('5.2'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-revision-3', qhBranchA2, { commit: commit => ({ ...commit, revision: 3 }) }), control: 'branch-a-2', reason: id => ({ csharp: `The commit has the revision 3, not the one after its parents, 2!`, typescript: `The commit '${id}' has the revision 3, not 2!` }), headReason: id => ({ csharp: `The commit has the revision 3, not the one after its parents, 2!`, typescript: `The commit '${id}' has revision 3, not 2!` }) });
    refusedAfter('commit-revision-of-its-parent', 'A commit following revision 1 naming the revision 1 itself: its revision is one more than the one of its parent. Of revision 2, it is taken.', B('5.2'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-revision-1', qhBranchA2, { commit: commit => ({ ...commit, revision: 1 }) }), control: 'branch-a-2', reason: id => ({ csharp: `The commit has the revision 1, not the one after its parents, 2!`, typescript: `The commit '${id}' has the revision 1, not 2!` }), headReason: id => ({ csharp: `The commit has the revision 1, not the one after its parents, 2!`, typescript: `The commit '${id}' has revision 1, not 2!` }) });
    refusedAfter('commit-of-another-network', 'A commit of the roaming network rn2 following revision 1 of rn1, its change set of rn2 as well, both identified and signed so. Of rn1, it is taken.', B('5.2'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-of-rn2', qhBranchA2, { changeSet: changeSet => ({ ...changeSet, roamingNetworkId: 'rn2' }), commit: commit => ({ ...commit, roamingNetworkId: 'rn2' }) }), control: 'branch-a-2', reason: id => ({ csharp: `The commit is for the roaming network 'rn2', not for 'rn1'!`, typescript: `The commit '${id}' is one of the roaming network 'rn2'!` }), headReason: id => ({ csharp: `The commit is for the roaming network 'rn2', not for 'rn1'!`, typescript: `The commit '${id}' is for the roaming network 'rn2', not for 'rn1'!` }) });
    refusedAfter('commit-of-another-epoch', 'A commit of the epoch 2 in a history of the first epoch: commits of different epochs are never one another\'s. Naming no epoch, it is of the first one and taken.', B('11.3'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-of-epoch-2', qhBranchA2, { commit: commit => ({ ...commit, epoch: 2 }) }), control: 'branch-a-2', reason: id => `The commit '${id}' is one of the epoch 2, but this history is of the epoch 1!`, headReason: id => ({ csharp: `The commit '${id}' is one of the epoch 2, but this history is of the epoch 1!`, typescript: `The commit '${id}' does not match epoch 1!` }) });
    const effectiveOfB2 = qhBranchB2.commit.eTags.find(eTag => eTag[0] === 'effectiveTree');
    refusedAfter('commit-effective-tree-of-another-version', 'A commit whose effectiveTree ETag is the one of another version, its json and cbor ETags as its change set leads to them: a commit is taken only where its version has every ETag it names. With its own one, it is taken.', B('5.2; 3; 8.2'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-effective-tree-of-b-2', qhBranchA2, { commit: commit => ({ ...commit, eTags: commit.eTags.map(eTag => eTag[0] === 'effectiveTree' && eTag[1] === effectiveOfB2[1] ? effectiveOfB2 : eTag) }) }), control: 'branch-a-2', reason: id => ({ csharp: `The change set of the commit does not lead to the ETags of the commit!`, typescript: `The commit '${id}' does not lead to its ETags!` }) });
    refusedAfter('commit-change-set-of-another-party', 'A commit whose change set sets a property of DE*GEF, signed by the key of Beta alone: the owner of what a change set changes signs it. Signed by DE*GEF, it is taken.', B('4.1; 5.2'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-a-2-signed-by-beta', qhBranchA2, { changeSet: changeSet => changeSet, signers: [ betaParty ] }), control: 'branch-a-2', reason: "Change 0: UpdateProperty of the ChargingStationOperator 'DE*GEF' ('dataSource') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!" });
    refusedAfter('commit-change-set-of-another-version', 'A commit of a change set made for revision 2 of the branch B, following revision 1: its beforeETags are not those of the version it applies to. The commit of the change set made for revision 1 is taken.', B('4; 5.2'),
                 { commits: [ 'commit-1' ], document: qhRemade('branch-b-3-after-1', qhBranchB3, { commit: commit => ({ ...commit, revision: 2, parentIds: [ qhCommit1.commit['@id'] ] }) }), control: 'branch-b-2', reason: { csharp: 'The change set does not fit this version of the roaming network: The JSON ETag (SHA256) differs!', typescript: 'The change set does not fit this version of the roaming network: the json ETag (sha256) is json:sha256:hex:' } });
    {
        const raw     = { roamingNetworkId: 'rn1', revision: 0, eTags: qhCommit1.commit.eTags };
        const genesis = signRoleOnCommit({ '@id': commitIdOf(raw, 'sha256'), ...raw }, [ qhLeader ], minute(1));
        refusedAfter('commit-another-genesis', 'Another genesis of rn1, of the version of revision 1, given after the genesis: a genesis starts another history. The commit of revision 1 is taken.', B('5.2'),
                     { document: qhHistory.keepDocument('another-genesis', genesis), control: 'commit-1', reason: id => `The genesis commit '${id}' starts another history!`, headReason: id => ({ csharp: `The genesis commit '${id}' starts another history!`, typescript: `The commit '${id}' must have one parent, or two for a merge!` }) });
    }
    refusedAfter('commit-v2-coverage-not-sufficing', 'Revision 1, its RNO commitSignature/v2 signatures naming the change set signatures of Alpha and Beta without the one of DE*GEF, which it adds, over the genesis held here: a commit signature covers signatures that suffice for the change set. Signed without naming any, it is taken.', B('5.4; 4.1'),
                 { document: qhHistory.keepDocument('commit-1-rno-v2-partial', qhCommit1V2Partial), control: 'commit-1-rno-signed', reason: "covers signatures of its change set that do not suffice: Change 0: Add of the ChargingStationOperator 'DE*GEF' needs a signature by the new identity key " });
    refusedAfter('commit-v2-names-signature-not-held', 'Revision 1, a RNO commitSignature/v2 signature of it naming, besides its three change set signatures, one by a key that did not sign it: a commit signature names signatures the commit holds. Naming the three, it is taken.', B('5.4'),
                 { document: qhHistory.keepDocument('commit-1-rno-v2-not-held', { ...qhCommit1V2Signed, signatures: signRoleOnCommitV2(qhCommit1.commit, [ { key: alphaParty } ], minute(1), csSignatures.map(s => s.keyId)).signatures.map(signature => ({ ...signature, changeSetSignatures: [ ...signature.changeSetSignatures, betaTariffsKey.id ] })) }),
                   control: qhHistory.keepDocument('commit-1-rno-v2', qhCommit1V2Signed), reason: `covers a signature of its change set by '${betaTariffsKey.id}', which the commit does not hold here!` });

    // The root a history starts from (10.5).
    const rootRefused = (id, description, basis, { history = qhHistory, document, control, reason, headReason = reason, replayed = true, deviates, headDeviates, headSelected = true }) => {
        const refusedFor = (why) => typeof why === 'function' ? why(JSON.parse(history.documents[document]).commit['@id']) : why;
        if (replayed)
            replay(`history-${id}`, history, 'refused', description, basis, { steps: [ { op: 'fromSnapshot', document } ], control, ...(deviates === undefined ? {} : deviation(deviates)), ...reasonOf(refusedFor(reason)) });
        if (headSelected)
            headRefused(id, description, basis, { history, root: document, control: { root: control }, reason: refusedFor(headReason), deviates: headDeviates });
    };
    const qhGenesisDocument = JSON.parse(qhHistory.documents.genesis);
    rootRefused('root-of-another-version', 'A snapshot of the genesis with the roaming network of revision 1: the version leads to the ETags of its commit. With its own one, it is taken.', B('10.5; 3'),
                { document: qhHistory.keepDocument('root-genesis-of-revision-1', { ...qhGenesisDocument, roamingNetwork: qhCommit1.content }), control: 'genesis', reason: { csharp: 'The roaming network does not have the ETags of the commit!', typescript: 'The roaming network of the snapshot does not lead to the ETags of its commit!' }, headReason: { csharp: 'The roaming network does not have the ETags of the commit!', typescript: 'The roaming network of the root snapshot does not lead to the ETags of its commit!' } });
    rootRefused('root-v2-naming-none', 'A snapshot of revision 1, an RNO commitSignature/v2 signature of it naming none of the signatures of its change set: none does not suffice for any change set. Naming Alpha and Beta, whether they suffice can not be told without the version before, and it is taken.', B('5.4; 10.5'),
                { document: qhHistory.keepDocument('root-commit-1-rno-v2-none', { commit: signRoleOnCommitV2(qhCommit1.commit, [ { key: alphaParty }, { key: betaParty } ], minute(1), []), roamingNetwork: qhCommit1.content }), control: 'root-commit-1-rno-v2-partial', reason: 'covers signatures of its change set that do not suffice: no signature of the change set is named!' });
    rootRefused('root-effective-last-changes-malformed', 'A snapshot of the genesis whose effectiveLastChanges is no array. Without it, the snapshot is taken.', B('10.5; 9.2'),
                { document: qhHistory.keepDocument('root-genesis-effective-last-changes', { ...qhGenesisDocument, effectiveLastChanges: {} }), control: 'genesis', reason: 'The effective last changes of a snapshot must be a JSON array!' });

    // The checkpoints of the DAG (10.1): the first one of revision 2 of the branch A, the next one of revision 3 of it.
    const qhCheckpointOf = (name, tip, commits, { sequence = 0, previousId, createdAt = minute(5), patch = (checkpoint) => checkpoint, signers = [ alphaParty, betaParty ] } = {}) => {
        const sorted  = commits.map(prepared => prepared.commit).sort((l, r) => l.revision - r.revision || (l['@id'] < r['@id'] ? -1 : 1));
        const content = patch({ roamingNetworkId: 'rn1', epoch: 1, sequence, ...(previousId === undefined ? {} : { previousId }), commitId: tip.commit['@id'], revision: tip.commit.revision, eTags: tip.commit.eTags,
                                commits: { '@merkleRoot': mth(hashOf('sha256'), sorted.map(commitLeafOf)).toString('hex'), '@size': sorted.length }, createdAt });
        const identified = { '@id': checkpointIdOf(content, 'sha256'), ...content };
        const checkpoint = { ...identified, signatures: signers.map(key => {
            const sig = { role: 'roamingNetworkOperator', signer: 'DE*RNO', signedAt: createdAt, algorithm: key.algorithm, keyId: key.id };
            return { ...sig, value: key.sign(roleSignatureInput(CONTEXTS.checkpointSignature, sig, 'checkpoint', checkpointAsSigned(identified))) };
        }) };
        qhHistory.keepDocument(name, checkpoint);
        return checkpoint;
    };
    const untilA2 = [ qhGenesis, qhCommit1, qhBranchA2 ];
    const lineA   = [ 'commit-1', 'branch-a-2', 'branch-a-3' ];
    const forkAB  = [ ...lineA, 'branch-b-2', 'branch-b-3', 'branch-b-4' ];
    if (qhCheckpointOf('checkpoint-branch-a-2', qhBranchA2, untilA2)['@id'] !== qhCheckpointBranchA2['@id'])
        fail('history-quorum-head: the checkpoint of revision 2 is made otherwise');
    const firstRefusedQH = (id, description, name, tip, commits, more, extra = {}) => {
        qhCheckpointOf(name, tip, commits, more);
        refusedAfter(id, description, B('10.1'), { op: 'takeCheckpoint', commits: forkAB, document: name, control: 'checkpoint-branch-a-2', ...extra });
    };
    const patched = (more) => ({ patch: checkpoint => ({ ...checkpoint, ...more }) });
    firstRefusedQH('checkpoint-of-another-network', 'A checkpoint of revision 2 naming the roaming network rn2. Naming rn1, it is taken.', 'checkpoint-branch-a-2-of-rn2', qhBranchA2, untilA2, patched({ roamingNetworkId: 'rn2' }), { reason: id => ({ csharp: `The checkpoint is for the roaming network 'rn2', not for 'rn1'!`, typescript: `The checkpoint '${id}' is one of the roaming network 'rn2'!` }), headReason: id => ({ csharp: `The checkpoint is for the roaming network 'rn2', not for 'rn1'!`, typescript: `The checkpoint '${id}' is for 'rn2', not 'rn1'!` }) });
    firstRefusedQH('checkpoint-of-another-revision', 'A checkpoint of the commit of revision 2 naming the revision 3: its revision is the one of its commit. Naming the revision 2, it is taken.', 'checkpoint-branch-a-2-revision-3', qhBranchA2, untilA2, patched({ revision: 3 }), { reason: id => ({ csharp: `The revision or the ETags of the checkpoint are not those of its commit!`, typescript: `The commit '${idA2}' of the checkpoint is unknown here, or not of its revision and ETags!` }), headReason: id => ({ csharp: `The revision or the ETags of the checkpoint are not those of its commit!`, typescript: `The checkpoint '${id}' does not match the revision or ETags of its commit '${idA2}'!` }) });
    firstRefusedQH('checkpoint-of-other-etags', 'A checkpoint of the commit of revision 2 naming the ETags of revision 3: its ETags are those of its commit. Naming those of revision 2, it is taken.', 'checkpoint-branch-a-2-other-etags', qhBranchA2, untilA2, patched({ eTags: qhBranchA3.commit.eTags }), { reason: id => ({ csharp: `The revision or the ETags of the checkpoint are not those of its commit!`, typescript: `The commit '${idA2}' of the checkpoint is unknown here, or not of its revision and ETags!` }), headReason: id => ({ csharp: `The revision or the ETags of the checkpoint are not those of its commit!`, typescript: `The checkpoint '${id}' does not match the revision or ETags of its commit '${idA2}'!` }) });
    firstRefusedQH('checkpoint-commits-incomplete', 'The first checkpoint, of revision 2, its tree of the commits without the genesis: the first checkpoint names every commit since the genesis. Of all three commits, it is taken.', 'checkpoint-branch-a-2-without-genesis', qhBranchA2, [ qhCommit1, qhBranchA2 ], {}, { reason: id => ({ csharp: `The commits of the checkpoint are not the commits since the latest checkpoint here!`, typescript: `The 3 commit(s) are not those of the checkpoint '${id}'!` }) });
    firstRefusedQH('checkpoint-commits-of-the-other-branch', 'The first checkpoint, of revision 2 of the branch A, its tree with the commit of revision 2 of the branch B as well, which its commit does not follow. Of the three commits it follows, it is taken.', 'checkpoint-branch-a-2-with-b-2', qhBranchA2, [ ...untilA2, qhBranchB2 ], {}, { reason: id => ({ csharp: `The commits of the checkpoint are not the commits since the latest checkpoint here!`, typescript: `The 3 commit(s) are not those of the checkpoint '${id}'!` }) });
    {
        qhCheckpointOf('checkpoint-branch-b-4', qhBranchB4, [ qhGenesis, qhCommit1, qhBranchB2, qhBranchB3, qhBranchB4 ]);
        refusedAfter('checkpoint-commit-unknown', 'The first checkpoint naming the commit of revision 4 of the branch B, which the history does not hold: a checkpoint is taken only with its commit held. The one of revision 2 of the branch A is taken.', B('10.1'),
                     { op: 'takeCheckpoint', commits: [ ...lineA, 'branch-b-2' ], document: 'checkpoint-branch-b-4', control: 'checkpoint-branch-a-2', reason: id => ({ csharp: `The commit '${idB4}' of the checkpoint is unknown here!`, typescript: `The commit '${idB4}' of the checkpoint is unknown here, or not of its revision and ETags!` }) });
    }

    // The next one, after the checkpoint of revision 2 of the branch A.
    const next = { sequence: 1, previousId: qhCheckpointBranchA2['@id'], createdAt: minute(6) };
    qhCheckpointOf('checkpoint-branch-a-3', qhBranchA3, [ qhBranchA3 ], next);
    replay('history-checkpoint-next', qhHistory, 'accepted', 'The checkpoint of revision 3 of the branch A after the one of revision 2: the next sequence, naming the one before, of the one commit since.', B('10.1'),
           { steps: [ { op: 'fromSnapshot', document: 'genesis' }, ...forkAB.map(name => ({ op: 'append', document: name })), { op: 'takeCheckpoint', document: 'checkpoint-branch-a-2' }, { op: 'takeCheckpoint', document: 'checkpoint-branch-a-3' } ] });
    const nextRefused = (id, description, name, tip, commits, more = {}, extra = {}) => {
        qhCheckpointOf(name, tip, commits, { ...next, ...more });
        refusedAfter(id, description, B('10.1'), { op: 'takeCheckpoint', commits: forkAB, checkpoints: [ 'checkpoint-branch-a-2' ], document: name, control: 'checkpoint-branch-a-3', ...extra });
    };
    nextRefused('checkpoint-sequence-skipped', 'The checkpoint after the one of the sequence 0 naming the sequence 2: the sequences follow one another. Of the sequence 1, it is taken.', 'checkpoint-branch-a-3-sequence-2', qhBranchA3, [ qhBranchA3 ], { sequence: 2 }, { reason: id => `The checkpoint does not follow the latest checkpoint '${qhCheckpointBranchA2['@id']}' of the sequence 0 here!`, headReason: id => ({ csharp: `The checkpoint does not follow the latest checkpoint '${qhCheckpointBranchA2['@id']}' of the sequence 0 here!`, typescript: `The checkpoint '${id}' does not follow the previous checkpoint '${qhCheckpointBranchA2['@id']}'!` }) });
    nextRefused('checkpoint-previous-unknown', 'The checkpoint of the sequence 1 naming as the one before a checkpoint the history does not hold. Naming the one it holds, it is taken.', 'checkpoint-branch-a-3-previous-unknown', qhBranchA3, [ qhBranchA3 ], { previousId: unknownId }, { reason: id => `The checkpoint does not follow the latest checkpoint '${qhCheckpointBranchA2['@id']}' of the sequence 0 here!`, headReason: id => ({ csharp: `The checkpoint does not follow the latest checkpoint '${qhCheckpointBranchA2['@id']}' of the sequence 0 here!`, typescript: `The checkpoint '${id}' does not follow the previous checkpoint '${qhCheckpointBranchA2['@id']}'!` }) });
    nextRefused('checkpoint-split-view', 'Another checkpoint of the sequence 0, of revision 3 of the branch A, after the one of revision 2: two checkpoints of one sequence are a split view. As the one of the sequence 1, it is taken.', 'checkpoint-branch-a-3-sequence-0', qhBranchA3, [ ...untilA2, qhBranchA3 ], { sequence: 0, previousId: undefined }, { reason: id => `This history has another checkpoint of the sequence 0: two checkpoints of one sequence are a split view!`, headReason: id => ({ csharp: `This history has another checkpoint of the sequence 0: two checkpoints of one sequence are a split view!`, typescript: `The checkpoint '${id}' does not follow the previous checkpoint '${qhCheckpointBranchA2['@id']}'!` }) });
    nextRefused('checkpoint-commit-not-following', 'The checkpoint of the sequence 1 naming revision 4 of the branch B, its tree of the three commits the branch A does not have: its commit follows the one of the checkpoint before. Of revision 3 of the branch A, it is taken.', 'checkpoint-branch-b-4-after-a-2', qhBranchB4, [ qhBranchB2, qhBranchB3, qhBranchB4 ], {}, { reason: id => ({ csharp: `The commit of the checkpoint does not follow the commit '${idA2}' of the latest checkpoint!`, typescript: `The commit of the checkpoint '${id}' does not follow the commit of the previous checkpoint!` }) });
    nextRefused('checkpoint-commit-of-the-one-before', 'The checkpoint of the sequence 1 naming the commit of the checkpoint before again, not as a final one: it is no new checkpoint. Of revision 3, it is taken.', 'checkpoint-branch-a-2-again', qhBranchA2, [ qhBranchA2 ], {}, { reason: id => ({ csharp: `The commit of the checkpoint does not follow the commit '${idA2}' of the latest checkpoint!`, typescript: `The 0 commit(s) are not those of the checkpoint '${id}'!` }) });
    nextRefused('checkpoint-commits-since-the-genesis', 'The checkpoint of the sequence 1, its tree of every commit since the genesis: a checkpoint after the first one names the commits since the one before. Of the one commit since, it is taken.', 'checkpoint-branch-a-3-since-genesis', qhBranchA3, [ ...untilA2, qhBranchA3 ], {}, { reason: id => ({ csharp: `The commits of the checkpoint are not the commits since the latest checkpoint here!`, typescript: `The 1 commit(s) are not those of the checkpoint '${id}'!` }) });

    // The RNO closes an epoch with what it has: a commit it did not have stays behind, and refuses no final checkpoint (11.2);
    // the next epoch starts from the version of the final checkpoint, without it (11.4).
    S('A server MUST NOT refuse a final checkpoint because its commit is not the head there', 'that a final checkpoint not of the head is taken, 11.2');
    S('Such commits stay behind in the ending epoch, where\nthey can still be read, and the next epoch starts without them (11.4)', 'that the next epoch starts without the commits staying behind, 11.2');
    const qhProfiles2    = profiles('sha512', [ 'Ed25519' ]);
    qhCheckpointOf('checkpoint-final-branch-a-2', qhBranchA2, untilA2, { patch: checkpoint => ({ ...checkpoint, final: true, next: { epoch: 2, profiles: qhProfiles2 } }) });
    const qhGenesis2     = { roamingNetworkId: 'rn1', revision: 0, eTags: qhBranchA2.commit.eTags, epoch: 2, profiles: qhProfiles2 };
    const qhGenesis2Id   = commitIdOf(qhGenesis2, qhProfiles2.identificationHash);
    const startsAtA2     = [ { op: 'startNextEpoch', genesisCommitId: qhGenesis2Id },
                             { op: 'expectHead', epoch: 2, revision: 0, commitId: qhGenesis2Id, eTags: qhGenesis2.eTags.map(eTag => etagText(eTag, 'history-quorum-head')) } ];
    for (const [ id, description, commits ] of [
        [ 'following', 'The final checkpoint of the first epoch, of revision 2 of the branch A, taken where revision 3 follows it already and the branch B leads with revision 4: the RNO did not have these commits, they stay behind in the ending epoch, and the second one starts from revision 2.', forkAB ],
        [ 'beside',    'The final checkpoint of the first epoch, of revision 2 of the branch A, its tip, taken where the branch B leads with revision 3: the RNO did not have the branch B, it stays behind in the ending epoch, and the second one starts from revision 2 of the branch A.', [ 'commit-1', 'branch-a-2', 'branch-b-2', 'branch-b-3' ] ] ])
        replay(`history-final-checkpoint-commits-${id}`, qhHistory, 'accepted', description, B('11.2; 11.4'),
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, ...commits.map(name => ({ op: 'append', document: name })), { op: 'takeCheckpoint', document: 'checkpoint-final-branch-a-2' }, ...startsAtA2 ] });

    // A commit given again with further signatures takes them (5.4), and the head is chosen by them (5.3): branch A leads once
    // Alpha and Beta signed its revision 2, whether they come with the commit or after it.
    S('Adding a commit signature, checkpoint or root attestation re-evaluates which tip is the head.', 'that adding a commit signature re-evaluates the head, 5.3');
    headSelection('head-selection-commit-signatures-given-later',
                  'Branch A at revision 2, given once signed by its hub alone and again, after the conflicting branch B, with the 2-of-2 roamingNetworkOperator commit signatures: the signatures are added to the commit held, and branch A leads, as where they came with it.',
                  `${qhBasis}; ${B('5.4')}`,
                  { commits: [ ...forkAB4, 'branch-a-2-rno' ],
                    at:      minute(120),
                    tips: [
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });
    replay('history-commit-signatures-given-later', qhHistory, 'accepted', 'Branch A at revision 2, taken signed by its hub alone and given again, after the conflicting branch B, with the 2-of-2 roamingNetworkOperator commit signatures: the signatures are added to the commit held, and it is the head in place of revision 4 of the branch B.', `${qhBasis}; ${B('5.4')}`,
           { steps: [ { op: 'fromSnapshot', document: 'genesis' }, ...forkAB4.map(name => ({ op: 'append', document: name })), expectHeadOf(qhHistory, qhBranchB4),
                      { op: 'append', document: 'branch-a-2-rno' }, expectHeadOf(qhHistory, qhBranchA2) ] });
    headSelection('head-selection-checkpoint-signatures-given-later',
                  'A checkpoint of revision 2 of the branch A, given once signed by Alpha and again signed by Beta: the signature is added to the checkpoint held, both holders vouch for its commit, and branch A leads.',
                  `${qhBasis}; ${B('10.2')}`,
                  { commits:     forkAB4,
                    checkpoints: [ qhHistory.keepDocument('checkpoint-branch-a-2-alpha', { ...qhCheckpointBranchA2, signatures: [ qhCheckpointBranchA2.signatures[0] ] }),
                                   qhHistory.keepDocument('checkpoint-branch-a-2-beta',  { ...qhCheckpointBranchA2, signatures: [ qhCheckpointBranchA2.signatures[1] ] }) ],
                    at:          minute(120),
                    tips: [
                        { commitId: idA2, revision: 2, quorumAnchoredRevision: 2 },
                        { commitId: idB4, revision: 4, quorumAnchoredRevision: null },
                    ] });
    replay('history-checkpoint-signature-given-later', qhHistory, 'accepted', 'A checkpoint of revision 2 of the branch A, taken signed by Alpha and given again signed by Beta: signatures may be added later, they do not change its identification.', B('10.2'),
           { steps: [ { op: 'fromSnapshot', document: 'genesis' }, ...forkAB.map(name => ({ op: 'append', document: name })), { op: 'takeCheckpoint', document: 'checkpoint-branch-a-2-alpha' }, { op: 'takeCheckpoint', document: 'checkpoint-branch-a-2-beta' } ] });

    // The snapshots and commits of an epoch, of the history-epochs.
    headSelection('head-selection-epoch-snapshot-without-epoch', 'The head after a snapshot of the genesis of the second epoch that names no epoch: its genesis, which names the epoch and its profiles itself, signed by one of the two holders of the quorum.', `${B('11.3')}; ${B('10.5')}`,
                  { history: epochs, root: 'epoch-2-snapshot-without-epoch', commits: [],
                    tips: [ { commitId: JSON.parse(epochs.documents['epoch-2-snapshot-without-epoch']).commit['@id'], revision: 0, quorumAnchoredRevision: null } ] });
    for (const { id, description, basis, ...more } of epochVectors)
        (more.root === undefined ? rootRefused : refusedAfter)(id, description, basis, { history: epochs, ...more });
    rootRefused('epoch-snapshot-property-unknown', "A snapshot of the genesis of the second epoch naming its epoch with a property 'comment' besides its number and profiles. As it is, it is taken.", `${B('11.1')}; ${B('10.5')}`,
                { history: epochs, document: 'epoch-2-snapshot-epoch-comment', control: snapshot2, reason: "Invalid epoch of the snapshot: An epoch must not name the property 'comment'!", replayed: false });
    rootRefused('epoch-snapshot-previous-property-unknown', "A snapshot of the genesis of the second epoch naming the epoch before with a property 'comment' besides its number, final checkpoint and ETags. As it is, it is taken.", `${B('11.3')}; ${B('10.5')}`,
                { history: epochs, document: 'epoch-2-snapshot-previous-comment', control: snapshot2WithPrevious, reason: "Invalid epoch of the snapshot: The epoch before must not name the property 'comment'!", replayed: false });
    rootRefused('epoch-snapshot-commit-algorithm-of-another-epoch', 'A snapshot of the genesis of the third epoch, of Ed25519 alone, its commit signed with Ed448, which the first epoch took. Signed with Ed25519, it is taken.', `${B('11.1')}; ${B('10.5')}`,
                { history: epochs, document: 'epoch-3-snapshot-Ed448', control: 'epoch-3-snapshot', reason: id => `The signature algorithm 'Ed448' of a signature of the commit '${id}' is not one of the epoch 3, Ed25519!`, replayed: false });
    refusedAfter('epoch-commit-of-another-epoch', 'A commit naming the epoch 2 after the genesis of the third epoch. Of the third epoch, it is taken.', B('11.3'),
                 { history: epochs, root: 'epoch-3-snapshot', document: 'epoch-3-commit-1-of-epoch-2', control: 'epoch-3-commit-1', reason: id => ({ csharp: `The commit '${id}' is one of the epoch 2, but this history is of the epoch 3!`, typescript: `The commit '${id}' does not match epoch 3!` }), replayed: false });


    // =================================================================================================================
    //  history-effective-templates: effective ParkingSpace and GridConnectionPoint.energyMeter templates (8.1, 9.2)
    // =================================================================================================================
    {
        const prkIdentity = keyOf('Ed25519', seedOf('DE*PRK, identity'));
        const prkSigning  = keyOf('Ed25519', seedOf('DE*PRK, signing'), { notAfter: NOT_AFTER, usages: [ 'infrastructure', 'party' ] });
        const grdIdentity = keyOf('Ed25519', seedOf('DE*GRD, identity'));
        const grdSigning  = keyOf('Ed25519', seedOf('DE*GRD, signing'), { notAfter: NOT_AFTER, usages: [ 'infrastructure', 'party' ] });
        const emmIdentity = keyOf('Ed25519', seedOf('EMH, identity'));
        const emmModels   = keyOf('Ed25519', seedOf('EMH, models'),     { notAfter: NOT_AFTER, usages: [ 'models', 'party' ] });

        const tplGenesis = {
            ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
            energyMeterManufacturers: [ {
                ...party('EMH', { en: 'EMH metering' }, [ emmIdentity ], [ emmModels ]),
                energyMeterModels: [ {
                    '@id':               'ED300L',
                    name:                { en: 'ED300L' },
                    hardwareRevisions:   [ '1.0', '2.0' ],
                    firmwareVersions:    [ '4.0', '4.1' ],
                } ],
                created:     T0,
                lastChange:  T0,
            } ],
            gridOperators: [ {
                ...party('DE*GRD', { en: 'Grid Operator Jena' }, [ grdIdentity ], [ grdSigning ]),
                created:     T0,
                lastChange:  T0,
            } ],
            parkingOperators: [ {
                ...party('DE*PRK', { en: 'Parking Jena' }, [ prkIdentity ], [ prkSigning ], {
                    parkingProducts: [ { '@id': 'PROD-A' }, { '@id': 'PROD-B' } ],
                }),
                created:     T0,
                lastChange:  T0,
            } ],
        };

        const tplHistory = generatedHistory(
            'history-effective-templates',
            'Effective ParkingSpace (from parkingSpaceTemplates) and GridConnectionPoint.energyMeter (from GridOperator energyMeterTemplates) tree digests (8.1, 9.2).',
            tplGenesis,
            leader
        );
        histories.push(tplHistory);
        const TPL = replaysOf(tplHistory);
        const TPL_BASIS = B('8.1; 9.2');

        const psChanges = [
            add('ParkingSpaceTemplate', {
                '@id':                 'TPL-1',
                roofed:                true,
                illuminated:           false,
                parkingProductIds:     [ 'PROD-B' ],
                parkingRestrictions:   [ 'Customers', 'EVOnly' ],
                images:                [ { url: 'https://example.org/tpl1.png', category: 'LOCATION', type: 'image/png' } ],
            }, [ 'ParkingOperator', 'DE*PRK' ]),
            add('ParkingSpaceTemplate', {
                '@id':                 'TPL-2',
                roofed:                false,
                refrigerationOutlet:   true,
                parkingRestrictions:   [ 'Handicapped', 'evonly' ],
                images:                [
                    { url: 'https://example.org/tpl1.png', category: 'LOCATION', type: 'image/png' },
                    { url: 'https://example.org/tpl2.png', category: 'LOCATION', type: 'image/png' },
                ],
            }, [ 'ParkingOperator', 'DE*PRK' ]),
            add('ParkingSpace', {
                '@id':                 'PS-1',
                illuminated:           true,
                parkingProductIds:     [ 'PROD-A' ],
                parkingRestrictions:   [ 'VIP' ],
                templateIds:           [ 'tpl-1', 'TPL-2' ],
            }, [ 'ParkingOperator', 'DE*PRK' ]),
        ];
        const psRawAfter = applied(tplHistory.head.content, psChanges, minute(1));
        const psEffectiveAfter = copyOf(psRawAfter);
        psEffectiveAfter.parkingOperators[0].parkingSpaces = [ {
            '@id':                 'PS-1',
            illuminated:           true,
            roofed:                true,
            refrigerationOutlet:   true,
            parkingProductIds:     [ 'PROD-A', 'PROD-B' ],
            parkingRestrictions:   [ 'Customers', 'EVOnly', 'Handicapped', 'VIP' ],
            images:                [
                { url: 'https://example.org/tpl1.png', category: 'LOCATION', type: 'image/png' },
                { url: 'https://example.org/tpl2.png', category: 'LOCATION', type: 'image/png' },
            ],
            templateIds:           [ 'tpl-1', 'TPL-2' ],
            created:               minute(1),
            lastChange:            minute(1),
        } ];

        const psCommit1 = tplHistory.take('parking-space-templates-1', tplHistory.prepare({
            createdAt:   minute(1),
            description: 'Add ParkingSpaceTemplates TPL-1 and TPL-2 and ParkingSpace PS-1',
            changes:     psChanges,
            signers:     [ prkSigning ],
            content:     psRawAfter,
            effective:   psEffectiveAfter,
        }));
        TPL.accepted('effective-parking-space-templates',
                     'A ParkingOperator defines parkingSpaceTemplates TPL-1 and TPL-2 and a ParkingSpace PS-1 referencing them: both C# and TypeScript derive the exact same effectiveTree ETag (single properties, case-insensitive parkingRestrictions union, image URL deduplication, and template removal).',
                     TPL_BASIS);

        // Update TPL-2 at minute(3) while PS-1 stays at minute(1), and add GridOperator energyMeterTemplates + GridConnectionPoint.energyMeter at minute(3)
        const gcpChanges = [
            update('ParkingSpaceTemplate', 'TPL-2', 'illuminated', undefined, false, [ 'ParkingOperator', 'DE*PRK' ]),
            add('EnergyMeterTemplate', {
                '@id':               'EMT-1',
                manufacturerId:      'EMH',
                modelId:             'ED300L',
                hardwareRevision:    '1.0',
                firmwareVersion:     '4.1',
                signatureMethods:    [ 'OCMF' ],
            }, [ 'GridOperator', 'DE*GRD' ]),
            add('GridConnectionPoint', {
                '@id':               'DE*GRD*GCP1',
                energyMeter: {
                    '@id':               'M-GCP-1',
                    role:                'grid',
                    serialNumber:        'SN-GCP-001',
                    hardwareRevision:    '2.0',
                    signatureMethods:    [ 'EDL40' ],
                    templateIds:         [ 'emt-1' ],
                    created:             minute(2),
                    lastChange:          minute(2),
                },
            }, [ 'GridOperator', 'DE*GRD' ]),
        ];
        const gcpRawAfter = applied(psCommit1.content, gcpChanges, minute(3));
        const gcpEffectiveAfter = copyOf(gcpRawAfter);
        gcpEffectiveAfter.parkingOperators[0].parkingSpaces = [ {
            ...psEffectiveAfter.parkingOperators[0].parkingSpaces[0],
            lastChange:            minute(3),
        } ];
        gcpEffectiveAfter.gridOperators[0].gridConnectionPoints = [ {
            '@id': 'DE*GRD*GCP1',
            energyMeter: {
                '@id':               'M-GCP-1',
                role:                'grid',
                manufacturerId:      'EMH',
                modelId:             'ED300L',
                serialNumber:        'SN-GCP-001',
                hardwareRevision:    '2.0',
                firmwareVersion:     '4.1',
                signatureMethods:    [ 'EDL40', 'OCMF' ],
                templateIds:         [ 'emt-1' ],
                created:             minute(2),
                lastChange:          minute(3),
            },
        } ];

        tplHistory.take('grid-connection-point-meter-templates-2', tplHistory.prepare({
            createdAt:   minute(3),
            description: 'Update TPL-2 and add GridOperator EnergyMeterTemplate EMT-1 and GridConnectionPoint DE*GRD*GCP1',
            changes:     gcpChanges,
            signers:     [ prkSigning, grdSigning ],
            content:     gcpRawAfter,
            effective:   gcpEffectiveAfter,
        }));
        TPL.accepted('effective-grid-connection-point-energy-meter-templates',
                     'Updating ParkingSpaceTemplate TPL-2 advances effective ParkingSpace lastChange to minute(3), and GridConnectionPoint DE*GRD*GCP1 embeds an energyMeter inheriting manufacturerId, modelId, firmwareVersion, signatureMethods union, and lastChange from EMT-1 without adding lastChange to GridConnectionPoint itself.',
                     TPL_BASIS);

        // ---- The effective parking spaces (9.2), calculated: a single value its own, else of the first of its templates
        //      giving one; an array its own united with those of its templates in their order, of elements of the same key
        //      the first one (texts compared without case, images by their URL), texts in ordinal order, images as given;
        //      its lastChange the latest of its own and of its templates. Anchored on the two given above first.
        const PS_SINGLES = [ 'roofed', 'illuminated', 'refrigerationOutlet' ];
        const PS_UNIONS  = { parkingProductIds: 'ordinal', parkingRestrictions: 'withoutCase', images: 'url' };
        const effectiveSpace = (space, templates) => {
            const named  = (space.templateIds ?? []).map(id => templates.find(template => template['@id'].toLowerCase() === id.toLowerCase())).filter(Boolean);
            const result = copyOf(space);
            for (const single of PS_SINGLES)
                if (result[single] === undefined) {
                    const giving = named.find(template => template[single] !== undefined);
                    if (giving !== undefined) result[single] = giving[single];
                }
            for (const [ union, rule ] of Object.entries(PS_UNIONS)) {
                const all  = [ space, ...named ].flatMap(source => source[union] ?? []);
                if (all.length === 0) continue;
                const key  = rule === 'url' ? (element => element.url) : rule === 'withoutCase' ? (element => element.toLowerCase()) : (element => element);
                const kept = all.filter((element, index) => all.findIndex(other => key(other) === key(element)) === index);
                result[union] = rule === 'url' ? kept : kept.sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
            }
            result.lastChange = [ space.lastChange, ...named.map(template => template.lastChange) ].sort().at(-1);
            return result;
        };
        // The energy meter of a grid connection point, of the energy meter templates of its grid operator, alike.
        const EM_SINGLES  = [ 'role', 'manufacturerId', 'modelId', 'hardwareRevision', 'firmwareVersion' ];
        const effectiveMeter = (meter, templates) => {
            const named  = (meter.templateIds ?? []).map(id => templates.find(template => template['@id'].toLowerCase() === id.toLowerCase())).filter(Boolean);
            const result = copyOf(meter);
            for (const single of EM_SINGLES)
                if (result[single] === undefined) {
                    const giving = named.find(template => template[single] !== undefined);
                    if (giving !== undefined) result[single] = giving[single];
                }
            const methods = [ ...new Set([ meter, ...named ].flatMap(source => source.signatureMethods ?? [])) ].sort();
            if (methods.length > 0) result.signatureMethods = methods;
            result.lastChange = [ meter.lastChange, ...named.map(template => template.lastChange) ].sort().at(-1);
            return result;
        };
        const effectiveOf = (raw) => {
            const effective = copyOf(raw);
            const operator  = effective.parkingOperators[0];
            operator.parkingSpaces = (operator.parkingSpaces ?? []).map(space => effectiveSpace(space, operator.parkingSpaceTemplates ?? []));
            for (const grid of effective.gridOperators ?? [])
                for (const point of grid.gridConnectionPoints ?? [])
                    if (point.energyMeter !== undefined)
                        point.energyMeter = effectiveMeter(point.energyMeter, grid.energyMeterTemplates ?? []);
            return effective;
        };
        anchor('history-effective-templates: the effective content of its first commit',  canonical(effectiveOf(psRawAfter)),  canonical(psEffectiveAfter));
        anchor('history-effective-templates: the effective content of its second commit', canonical(effectiveOf(gcpRawAfter)), canonical(gcpEffectiveAfter));

        const PRK         = [ 'ParkingOperator', 'DE*PRK' ];
        const tplPrepare  = (createdAt, what, changes) => {
            const content = applied(tplHistory.head.content, changes, createdAt);
            return tplHistory.prepare({ createdAt, description: what, changes, signers: [ prkSigning ], content, effective: effectiveOf(content) });
        };

        // The order of templateIds is content (9.1): PS-2 names TPL-2 before TPL-1, so that it takes the single values of
        // TPL-2 first - not roofed, not illuminated - and, of the parking restrictions both give without case, the
        // spelling of TPL-2, 'evonly'. TPL-3 is named by no parking space.
        tplHistory.take('template-order-3', tplPrepare(minute(4), 'Add ParkingSpaceTemplate TPL-3 and ParkingSpace PS-2 naming TPL-2 before TPL-1', [
            add('ParkingSpaceTemplate', { '@id': 'TPL-3', roofed: true, illuminated: true, parkingRestrictions: [ 'Customers' ] }, PRK),
            add('ParkingSpace',         { '@id': 'PS-2', parkingProductIds: [ 'PROD-A' ], templateIds: [ 'TPL-2', 'TPL-1' ] }, PRK),
        ]));
        if (effectiveOf(tplHistory.head.content).parkingOperators[0].parkingSpaces.find(space => space['@id'] === 'PS-2').roofed !== false)
            fail('history-effective-templates: PS-2 does not take the single values of TPL-2 first');
        TPL.accepted('effective-template-order',
                     'A ParkingSpace PS-2 naming TPL-2 before TPL-1: the order of templateIds is content, so that PS-2 takes the single values of TPL-2 first (roofed and illuminated false, where PS-1, naming TPL-1 first, is roofed), and of the parking restrictions both templates give without case the spelling of the first, TPL-2.',
                     `${B('9.1')}; ${B('9.2')}`);

        // A member names no template that does not exist, each at most once; a template a member names is not removed (9.1).
        const ps3 = (templateIds) => add('ParkingSpace', { '@id': 'PS-3', templateIds }, PRK);
        const ps3Control = tplHistory.keep('template-ps-3-naming-tpl-3', tplPrepare(minute(5), 'Add ParkingSpace PS-3 naming TPL-3', [ ps3([ 'TPL-3' ]) ]));
        TPL.refused('template-unknown', 'A ParkingSpace PS-3 naming the template TPL-9, which does not exist: a member names no template that does not exist. Naming TPL-3, it is taken.', B('9.1'),
                    'template-ps-3-naming-tpl-9', tplPrepare(minute(5), 'Add ParkingSpace PS-3 naming TPL-9', [ ps3([ 'TPL-9' ]) ]), ps3Control,
                    { reason: "The template 'TPL-9' of the parking space 'PS-3' is unknown at the parking operator 'DE*PRK'!" });
        TPL.refused('template-named-twice', 'A ParkingSpace PS-3 naming TPL-3 twice, the second time in other case: a member names each template at most once, identifications compared without case. Naming it once, it is taken.', B('9.1'),
                    'template-ps-3-naming-tpl-3-twice', tplPrepare(minute(5), 'Add ParkingSpace PS-3 naming TPL-3 twice', [ ps3([ 'TPL-3', 'tpl-3' ]) ]), ps3Control,
                    { reason: "A template of the parking space 'PS-3' must not be given twice!" });

        const removeTemplate = (id) => remove('ParkingSpaceTemplate', id, found(tplHistory, 'ParkingSpaceTemplate', id), PRK);
        const removeTpl3     = tplPrepare(minute(5), 'Remove ParkingSpaceTemplate TPL-3', [ removeTemplate('TPL-3') ]);
        TPL.refused('template-named-removed', 'Removing ParkingSpaceTemplate TPL-1, which PS-1 (as tpl-1) and PS-2 name: a template a member names can not be removed. Removing TPL-3, which no member names, is taken.', B('9.1'),
                    'template-remove-tpl-1', tplPrepare(minute(5), 'Remove ParkingSpaceTemplate TPL-1', [ removeTemplate('TPL-1') ]),
                    tplHistory.keep('template-remove-tpl-3', removeTpl3),
                    { reason: "The template 'tpl-1' of the parking space 'PS-1' is unknown at the parking operator 'DE*PRK'!" });
        tplHistory.take('template-remove-tpl-3', removeTpl3);

        // A group gives its members nothing (9.3): a ParkingSpaceGroup naming PS-1 and PS-2 changes neither of them.
        const beforeGroup = effectiveOf(tplHistory.head.content).parkingOperators[0].parkingSpaces;
        tplHistory.take('parking-space-group-5', tplPrepare(minute(6), 'Add ParkingSpaceGroup PSG-1 of PS-1 and PS-2', [
            add('ParkingSpaceGroup', { '@id': 'PSG-1', name: { en: 'Both spaces' }, parkingSpaceIds: [ 'PS-1', 'PS-2' ] }, PRK),
        ]));
        if (canonical(effectiveOf(tplHistory.head.content).parkingOperators[0].parkingSpaces) !== canonical(beforeGroup))
            fail('history-effective-templates: the group changes a parking space');
        TPL.accepted('effective-group-gives-nothing',
                     'TPL-3 removed, which no member names, then a ParkingSpaceGroup PSG-1 naming PS-1 and PS-2: a group gives its members nothing, neither of them changes, nor its lastChange.',
                     `${B('9.1')}; ${B('9.3')}`);
    }


    // =================================================================================================================
    //  history-effective-operator-templates: effective EVSEs, charging stations, charging pools and charging tariffs of
    //  the templates of a charging station operator (9.1, 9.2)
    // =================================================================================================================
    {
        const tplIdentity = keyOf('Ed25519', seedOf('DE*TPL, identity'));
        const tplSigning  = keyOf('Ed25519', seedOf('DE*TPL, signing'), { notAfter: NOT_AFTER, usages: [ 'infrastructure', 'party', 'tariffs' ] });

        const opGenesis = {
            ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
            chargingStationOperators: [ {
                ...party('DE*TPL', { en: 'Template Charging' }, [ tplIdentity ], [ tplSigning ]),
                created:     T0,
                lastChange:  T0,
            } ],
        };

        const opHistory = generatedHistory(
            'history-effective-operator-templates',
            'Effective EVSEs, charging stations, charging pools and charging tariffs of the EVSE, charging station, charging pool and charging tariff templates of a charging station operator (9.1, 9.2).',
            opGenesis,
            leader
        );
        histories.push(opHistory);
        const OPT = replaysOf(opHistory);

        // ---- The effective members of a charging station operator (9.2), calculated as WWCP_POI3 and WWCP_POI.TS calculate
        //      them: a single value its own, else of the first of its templates giving one; an array its own united with
        //      those of its templates in their order, of elements of the same key the first, then in the ordinal order of
        //      their keys, but images, kept as given; the elements of a charging tariff its own, else those of the first
        //      template giving them, as a whole; the charging tariffs of an EVSE its own, else the chargingTariffId of the
        //      first of its templates giving one, else of its charging station's, else of its charging pool's. Its lastChange
        //      the latest of its own, of its templates, of the template its charging tariff is of and, for a charging station
        //      and pool, of what it embeds. Anchored on the effective content given by hand below.
        const ordinal   = (left, right) => left < right ? -1 : left > right ? 1 : 0;
        const templates = (all, ids) => (ids ?? []).map(id => (all ?? []).find(template => template['@id'].toLowerCase() === id.toLowerCase())).filter(Boolean);
        const latest    = (...times) => times.filter(Boolean).sort().at(-1);
        const SINGLES   = {
            evse:     [ 'physicalReference', 'currentTypes', 'chargingModes', 'maxVoltage', 'maxCurrent', 'maxPower', 'geoLocation', 'maxReservationDuration',
                        'reachDistance', 'operationTimeout', 'extendedOperationTimeout', 'floorLevel' ],
            station:  [ 'physicalReference', 'address', 'geoLocation', 'hotline', 'webPaymentURL', 'manufacturerId', 'modelId', 'modelURL', 'hardwareRevision',
                        'firmwareVersion', 'openingTimes', 'accessibility', 'calibrationInfo', 'certificationInfo', 'maxPower' ],
            pool:     [ 'address', 'geoLocation', 'parkingType', 'accessibility', 'hotline', 'webPaymentURL', 'gridConnectionPointId', 'openingTimes', 'energyMix',
                        'timeZone', 'entranceAddress', 'entranceLocation', 'exitAddress', 'exitLocation', 'arrivalInstructions', 'chargingWhenClosed',
                        'assistanceServiceDetails' ],
            tariff:   [ 'currency', 'tariffURL', 'energyMix', 'tariffType', 'minPrice', 'maxPrice', 'validFrom', 'validUntil' ],
        };
        const byKey     = (key) => ({ key, sorted: true });
        const UNIONS    = {
            evse:     { chargingConnectors: byKey(element => element['@id']), brands: byKey(element => element['@id']), images: { key: element => element.url, sorted: false },
                        standards: byKey(element => element), acceptedEMobilityProviderIds: byKey(element => element) },
            station:  { brands: byKey(element => element['@id']), images: { key: element => element.url, sorted: false }, vehicleTypes: byKey(element => element),
                        euVehicleCategories: byKey(element => element), features: byKey(element => element), parkingSpaceIds: byKey(element => element),
                        certificateIds: byKey(element => element), signatureMethods: byKey(element => element),
                        transparencySoftwareStatus: byKey(element => element.transparencySoftwareId) },
            pool:     { dataLicenses: byKey(element => element['@id']), brands: byKey(element => element['@id']), images: { key: element => element.url, sorted: false },
                        authenticationModes: byKey(element => element.type), facilities: byKey(element => element), uiFeatures: byKey(element => element),
                        features: byKey(element => element), parkingRestrictions: byKey(element => element), services: byKey(element => element),
                        standards: byKey(element => element), nutsCodes: byKey(element => element) },
            tariff:   { paymentMeans: byKey(element => element), paymentBrands: byKey(element => element) },
        };
        const takeTemplates = (member, named, level) => {
            const result = copyOf(member);
            for (const single of SINGLES[level])
                if (result[single] === undefined) {
                    const giving = named.find(template => template[single] !== undefined);
                    if (giving !== undefined) result[single] = copyOf(giving[single]);
                }
            for (const [ union, { key, sorted } ] of Object.entries(UNIONS[level])) {
                const all = [ member, ...named ].flatMap(source => source[union] ?? []);
                if (all.length === 0) continue;
                const kept = all.filter((element, index) => all.findIndex(other => key(other) === key(element)) === index).map(copyOf);
                result[union] = sorted ? kept.sort((left, right) => ordinal(key(left), key(right))) : kept;
            }
            return result;
        };
        const tariffOf = (named) => named.find(template => template.chargingTariffId !== undefined);
        const effectiveOf = (raw) => {
            const effective = copyOf(raw);
            for (const operator of effective.chargingStationOperators ?? []) {
                operator.chargingTariffs = operator.chargingTariffs?.map(tariff => {
                    if ((tariff.templateIds ?? []).length === 0) return tariff;
                    const named  = templates(operator.chargingTariffTemplates, tariff.templateIds);
                    const result = takeTemplates(tariff, named, 'tariff');
                    if ((tariff.elements ?? []).length === 0) {
                        const giving = named.find(template => (template.elements ?? []).length > 0);
                        if (giving !== undefined) result.elements = copyOf(giving.elements);
                    }
                    result.lastChange = latest(tariff.lastChange, ...named.map(template => template.lastChange));
                    return result;
                });
                operator.chargingPools = operator.chargingPools?.map(pool => {
                    const poolTemplates = templates(operator.chargingPoolTemplates, pool.templateIds);
                    let anyStation = false;
                    const stations = pool.chargingStations?.map(station => {
                        const stationTemplates = templates(operator.chargingStationTemplates, station.templateIds);
                        let anyEVSE = false;
                        const evses = station.EVSEs?.map(evse => {
                            const evseTemplates = templates(operator.EVSETemplates, evse.templateIds);
                            const source        = (evse.chargingTariffIds ?? []).length > 0 ? undefined
                                                : tariffOf(evseTemplates) ?? tariffOf(stationTemplates) ?? tariffOf(poolTemplates);
                            if (evseTemplates.length === 0 && source === undefined) return evse;
                            anyEVSE = true;
                            const result = takeTemplates(evse, evseTemplates, 'evse');
                            if (source !== undefined) result.chargingTariffIds = [ source.chargingTariffId ];
                            result.lastChange = latest(evse.lastChange, ...evseTemplates.map(template => template.lastChange), source?.lastChange);
                            return result;
                        });
                        if (stationTemplates.length === 0 && !anyEVSE) return station;
                        anyStation = true;
                        const result = takeTemplates(station, stationTemplates, 'station');
                        if (evses !== undefined) result.EVSEs = evses;
                        result.lastChange = latest(station.lastChange, ...stationTemplates.map(template => template.lastChange), ...(evses ?? []).map(evse => evse.lastChange));
                        return result;
                    });
                    if (poolTemplates.length === 0 && !anyStation) return pool;
                    const result = takeTemplates(pool, poolTemplates, 'pool');
                    if (stations !== undefined) result.chargingStations = stations;
                    result.lastChange = latest(pool.lastChange, ...poolTemplates.map(template => template.lastChange), ...(stations ?? []).map(station => station.lastChange));
                    return result;
                });
            }
            return effective;
        };

        const TPL_OP  = [ 'ChargingStationOperator', 'DE*TPL' ];
        const opPrepare = (createdAt, what, changes) => {
            const content = applied(opHistory.head.content, changes, createdAt);
            return opHistory.prepare({ createdAt, description: what, changes, signers: [ tplSigning ], content, effective: effectiveOf(content) });
        };

        // Two DC EVSE templates, ET1 and ET2, the second giving two connectors, one of them of the key of the one of ET1,
        // and a charging tariff; a charging station template giving its maximum power and a charging tariff, a charging
        // pool template its time zone and one; a charging tariff given whole, T1, and one of a charging tariff template, T2.
        // The EVSE E1*1 names ET2 before ET1 and has a maximum power of its own, E1*2 names ET1, which gives no charging
        // tariff, so that it takes the one of the station template, and E1*3 names no template, but takes that charging
        // tariff all the same.
        const image   = (name) => ({ url: `https://tpl.example/${name}.png`, category: 'LOCATION', type: 'image/png' });
        const energy  = (price) => [ { priceComponents: [ { type: 'ENERGY', price: { [RAW]: price }, stepSize: 1 } ] } ];
        const opChanges = [
            add('ChargingTariff',          { '@id': 'DE*TPL*T1', name: { en: 'Station' }, currency: 'EUR', elements: energy('0.59') }),
            add('ChargingTariffTemplate',  { '@id': 'DE*TPL*TT1', name: { en: 'Standard' }, currency: 'EUR', tariffURL: 'https://tpl.example/tariffs/standard', elements: energy('0.49') }),
            add('ChargingTariff',          { '@id': 'DE*TPL*T2', name: { en: 'Standard' }, templateIds: [ 'DE*TPL*TT1' ] }),
            add('EVSETemplate',            { '@id': 'DE*TPL*ET1', name: { en: 'DC 150' }, currentTypes: [ 'DC' ], maxPower: 150000,
                                             chargingConnectors: [ { '@id': '1', type: 'IEC_62196_T2_COMBO', format: 'CABLE' } ], images: [ image('dc') ] }),
            add('EVSETemplate',            { '@id': 'DE*TPL*ET2', name: { en: 'DC 50, two connectors' }, maxPower: 50000, chargingTariffId: 'DE*TPL*T2',
                                             chargingConnectors: [ { '@id': '1', type: 'CHADEMO', format: 'CABLE' }, { '@id': '2', type: 'IEC_62196_T2_COMBO', format: 'CABLE' } ],
                                             images: [ image('chademo'), image('dc') ] }),
            add('ChargingStationTemplate', { '@id': 'DE*TPL*ST1', name: { en: 'Three EVSEs' }, maxPower: 250000, chargingTariffId: 'DE*TPL*T1' }),
            add('ChargingPoolTemplate',    { '@id': 'DE*TPL*PT1', name: { en: 'Jena' }, timeZone: 'Europe/Berlin', chargingTariffId: 'DE*TPL*T2' }),
            add('ChargingPool',            { '@id': 'DE*TPL*P1', name: { en: 'Templates' }, templateIds: [ 'DE*TPL*PT1' ], chargingStations: [ {
                                                 '@id': 'DE*TPL*S1', templateIds: [ 'DE*TPL*ST1' ], EVSEs: [
                                                     { '@id': 'DE*TPL*E1*1', maxPower: 100000, templateIds: [ 'DE*TPL*ET2', 'DE*TPL*ET1' ], created: minute(1), lastChange: minute(1) },
                                                     { '@id': 'DE*TPL*E1*2', templateIds: [ 'DE*TPL*ET1' ], created: minute(1), lastChange: minute(1) },
                                                     { '@id': 'DE*TPL*E1*3', maxPower: 22000, created: minute(1), lastChange: minute(1) },
                                                 ], created: minute(1), lastChange: minute(1) } ] }),
        ];
        const opRaw1 = applied(opHistory.head.content, opChanges, minute(1));

        // By hand: what each takes.
        const opEffective1 = copyOf(opRaw1);
        const op1          = opEffective1.chargingStationOperators[0];
        op1.chargingTariffs = [
            op1.chargingTariffs[0],
            { '@id': 'DE*TPL*T2', name: { en: 'Standard' }, currency: 'EUR', tariffURL: 'https://tpl.example/tariffs/standard', elements: energy('0.49'),
              templateIds: [ 'DE*TPL*TT1' ], created: minute(1), lastChange: minute(1) },
        ];
        op1.chargingPools = [ { '@id': 'DE*TPL*P1', name: { en: 'Templates' }, timeZone: 'Europe/Berlin', templateIds: [ 'DE*TPL*PT1' ], chargingStations: [ {
            '@id': 'DE*TPL*S1', maxPower: 250000, templateIds: [ 'DE*TPL*ST1' ], EVSEs: [
                { '@id': 'DE*TPL*E1*1', maxPower: 100000, currentTypes: [ 'DC' ],
                  chargingConnectors: [ { '@id': '1', type: 'CHADEMO', format: 'CABLE' }, { '@id': '2', type: 'IEC_62196_T2_COMBO', format: 'CABLE' } ],
                  images: [ image('chademo'), image('dc') ], chargingTariffIds: [ 'DE*TPL*T2' ], templateIds: [ 'DE*TPL*ET2', 'DE*TPL*ET1' ], created: minute(1), lastChange: minute(1) },
                { '@id': 'DE*TPL*E1*2', currentTypes: [ 'DC' ], maxPower: 150000, chargingConnectors: [ { '@id': '1', type: 'IEC_62196_T2_COMBO', format: 'CABLE' } ],
                  images: [ image('dc') ], chargingTariffIds: [ 'DE*TPL*T1' ], templateIds: [ 'DE*TPL*ET1' ], created: minute(1), lastChange: minute(1) },
                { '@id': 'DE*TPL*E1*3', maxPower: 22000, chargingTariffIds: [ 'DE*TPL*T1' ], created: minute(1), lastChange: minute(1) },
            ], created: minute(1), lastChange: minute(1) } ], created: minute(1), lastChange: minute(1) } ];
        anchor('history-effective-operator-templates: the effective content of its first commit', canonical(effectiveOf(opRaw1)), canonical(opEffective1));

        opHistory.take('operator-templates-1', opPrepare(minute(1), 'Add EVSE, charging station, charging pool and charging tariff templates, two charging tariffs and a charging pool naming the templates', opChanges));
        OPT.accepted('effective-operator-templates',
                     'A charging station operator adds EVSE templates ET1 and ET2, a charging station template, a charging pool template, a charging tariff template, charging tariffs T1 and T2 (of the template) and a pool of a station with three EVSEs: E1*1 names ET2 before ET1 and has a maxPower of its own, so that it takes the currentTypes of ET1, the connectors of ET2 (the one of ET1 of a key ET2 gives is not taken), the images of ET2 and the charging tariff of ET2; E1*2 names ET1, which names no charging tariff, and takes the one of the station template; E1*3 names no template, and takes that charging tariff as well. Both calculate the same effectiveTree ETag.',
                     `${B('9.1')}; ${B('9.2')}`);

        // A change of a template changes every member naming it (9.2): ET1 rated 160 kW, E1*1 keeps its own maxPower, E1*2
        // takes the new one, and every lastChange naming ET1, and of the station and the pool, is the one of ET1.
        const et1Power = opPrepare(minute(2), 'ET1 rated 160 kW', [ update('EVSETemplate', 'DE*TPL*ET1', 'maxPower', 150000, 160000) ]);
        const et1Station = effectiveOf(et1Power.content).chargingStationOperators[0].chargingPools[0].chargingStations[0];
        if (et1Station.EVSEs[1].maxPower !== 160000 || et1Station.EVSEs[0].maxPower !== 100000 || et1Station.lastChange !== minute(2) || et1Station.EVSEs[2].lastChange !== minute(1))
            fail('history-effective-operator-templates: the change of ET1 does not change what names it alone');
        opHistory.take('operator-template-changed-2', et1Power);
        OPT.accepted('effective-operator-template-changed',
                     'The EVSE template ET1 rated 160 kW: E1*2, naming it, takes the new maxPower, E1*1 keeps its own; the lastChange of both, of the station and of the pool is the one of ET1, that of E1*3, naming no template of it, stays.',
                     B('9.2'));

        // What is invalid as it is effective (9.2): a station rated above its effective EVSEs together, a charging tariff of
        // a template without a currency; a member naming a template that does not exist, and a template naming a charging
        // tariff that does not exist (9.1). Each against the change that is valid.
        const powerOf = (maxPower) => opPrepare(minute(3), `ST1 rated ${maxPower / 1000} kW`, [ update('ChargingStationTemplate', 'DE*TPL*ST1', 'maxPower', 250000, maxPower) ]);
        OPT.refused('effective-station-above-its-evses', 'The charging station template ST1 rated 300 kW, above the 282 kW of the effective EVSEs of S1 together (100 kW of its own, 160 kW of ET1, 22 kW of its own): a charging station is invalid as it is effective. Rated 282 kW, it is taken.', B('9.2'),
                    'operator-st1-300kw', powerOf(300000), opHistory.keep('operator-st1-282kw', powerOf(282000)),
                    { reason: "Change 0: The given JSON representation of a charging station operator is invalid: The charging station 'DE*TPL*S1' with the properties of its templates 'DE*TPL*ST1' is invalid: The maximum power of the charging station 'DE*TPL*S1', 300000 W, must not exceed the 282000 W of all its EVSEs together! (Parameter 'MaxPower')" });

        const tariffOfTT2 = (tt2) => opPrepare(minute(3), 'Add the charging tariff template TT2 and the charging tariff T3 of it', [
            add('ChargingTariffTemplate', { '@id': 'DE*TPL*TT2', name: { en: 'Night' }, ...tt2, elements: energy('0.39') }),
            add('ChargingTariff',         { '@id': 'DE*TPL*T3', name: { en: 'Night' }, templateIds: [ 'DE*TPL*TT2' ] }),
        ]);
        OPT.refused('effective-tariff-without-currency', 'A charging tariff T3 of a template TT2 giving its elements, but no currency, neither T3 giving one: a charging tariff has a currency as it is effective. TT2 giving one, it is taken.', B('9.2'),
                    'operator-tt2-without-currency', tariffOfTT2({}), opHistory.keep('operator-tt2-eur', tariffOfTT2({ currency: 'EUR' })),
                    { reason: "Change 1: The given JSON representation of a charging station operator is invalid: The charging tariff 'DE*TPL*T3' with the properties of its templates 'DE*TPL*TT2' is invalid: it has no currency, neither of its own nor of its templates!" });

        const e13Templates = (templateIds) => opPrepare(minute(3), `E1*3 naming ${templateIds.join(', ')}`, [ update('EVSE', 'DE*TPL*E1*3', 'templateIds', undefined, templateIds) ]);
        OPT.refused('effective-evse-template-unknown', 'The EVSE E1*3 naming the EVSE template ET9, which does not exist: a member names no template that does not exist. Naming ET2, it is taken.', B('9.1'),
                    'operator-e13-naming-et9', e13Templates([ 'DE*TPL*ET9' ]), opHistory.keep('operator-e13-naming-et2', e13Templates([ 'DE*TPL*ET2' ])),
                    { reason: "Change 0: The given JSON representation of a charging station operator is invalid: The template 'DE*TPL*ET9' of the EVSE 'DE*TPL*E1*3' is unknown at the operator 'DE*TPL'! (Parameter 'EVSETemplates')" });

        const et3Tariff = (chargingTariffId) => opPrepare(minute(3), `Add the EVSE template ET3 naming ${chargingTariffId}`, [
            add('EVSETemplate', { '@id': 'DE*TPL*ET3', name: { en: 'AC 22' }, currentTypes: [ 'AC_ThreePhases' ], maxPower: 22000, chargingTariffId }),
        ]);
        OPT.refused('effective-template-tariff-unknown', 'An EVSE template ET3 naming the charging tariff T9, which does not exist: a template names no charging tariff that does not exist. Naming T1, it is taken.', B('9.1'),
                    'operator-et3-naming-t9', et3Tariff('DE*TPL*T9'), opHistory.keep('operator-et3-naming-t1', et3Tariff('DE*TPL*T1')),
                    { reason: "Change 0: The given JSON representation of a charging station operator is invalid: The charging tariff 'DE*TPL*T9' of the template 'DE*TPL*ET3' is unknown at the operator 'DE*TPL'! (Parameter 'EVSETemplates')" });
    }


    // =================================================================================================================
    //  history-checkpoint-price-statements: the price statements a checkpoint names, given along with it (12.3), each
    //  signed with an algorithm of the epoch of the checkpoint (11.1, 11.4)
    // =================================================================================================================
    {
        const prcIdentity  = keyOf('Ed25519', seedOf('DE*PRC, identity'));
        const prcEd25519   = keyOf('Ed25519', seedOf('DE*PRC, price statements, Ed25519'), { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });
        const prcES256     = keyOf('ES256',   seedOf('DE*PRC, price statements, ES256'),   { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });

        const prc = generatedHistory(
            'history-checkpoint-price-statements',
            'The roaming network rn1 of DE*RNO and the charging station operator DE*PRC, whose price statements are signed with an Ed25519 and an ES256 key, through two epochs: the first of every algorithm, the second of Ed25519 alone. Its checkpoints name price statements, given along with them (12.3).',
            { ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
              chargingStationOperators: [ { ...party('DE*PRC', { en: 'Price Charging' }, [ prcIdentity ], [ prcEd25519, prcES256 ]), created: T0, lastChange: T0 } ] },
            leader);
        histories.push(prc);
        const PRC = replaysOf(prc);
        const PB  = `${B('12.3')}, ${B('11.1')}, ${B('11.4')}`;
        quoted(SPEC, 'valid at `signedAt`, with an algorithm of the epoch of the checkpoint (11.1), and no two of one entity (12.1) and', 'that the price statements a checkpoint names are signed with an algorithm of its epoch');

        /** The prices of DE*PRC*T1, an energy price as written (its text matters to canonical JSON). */
        const priceStatusOf = (price) => parseRaw(`{"prices":[{"chargingTariffId":"DE*PRC*T1","elements":[{"priceComponents":[{"type":"ENERGY","price":${price},"stepSize":1}]}]}]}`);

        /** A price statement of an EVSE of DE*PRC, signed with the given key: verified by node:crypto as it is made. */
        const statementOf = (key, entityId, signedAt, price, roamingNetworkId = 'rn1') => {
            const unsigned  = { '@context': CONTEXTS.priceStatement, roamingNetworkId, entityType: 'EVSE', entityId,
                                priceStatus: priceStatusOf(price),
                                validFrom: signedAt, sequence: 0, role: 'chargingStationOperator', signer: 'DE*PRC', signedAt, algorithm: key.algorithm, keyId: key.id };
            const statement = { ...unsigned, value: key.sign(canonical(unsigned)) };
            if (verifiesWith(key.algorithm, key.json.key, canonical(unsigned), statement.value) !== true)
                fail(`${prc.id}: node:crypto does not verify the price statement of ${entityId}`);
            return statement;
        };

        const renamedPrc = (at, en) => prc.prepare({ createdAt: at, description: `rn1: ${en}`, signers: [ alphaParty, betaParty ],
                                                     changes: [ update('RoamingNetwork', 'rn1', 'name', found(prc, 'RoamingNetwork', 'rn1', 'name'), { en }) ] });

        // The first epoch, of every algorithm: its checkpoint names a statement signed with ES256 and one with Ed25519.
        prc.take('prc-epoch-1-commit-1', renamedPrc(minute(1), 'Example of price statements'));
        const statements1 = [ statementOf(prcES256, 'DE*PRC*E1*1', minute(1), '0.42'), statementOf(prcEd25519, 'DE*PRC*E1*2', minute(1), '0.39') ];
        prc.takeCheckpoint('prc-epoch-1-checkpoint-0', prc.checkpoint({ createdAt: minute(2), signers: by(alphaParty, betaParty), priceStatements: statements1 }),
                           { priceStatements: prc.keepDocument('prc-epoch-1-checkpoint-0-price-statements', statements1) });
        PRC.accepted('checkpoint-price-statements-of-every-algorithm', 'A checkpoint of the first epoch, of every algorithm, naming a price statement signed with ES256 and one signed with Ed25519, given along with it: taken.', PB);

        // The second epoch, of Ed25519 alone.
        prc.take('prc-epoch-1-commit-2', renamedPrc(minute(3), 'Example of price statements in two epochs'));
        prc.takeCheckpoint('prc-epoch-1-checkpoint-1', prc.checkpoint({ createdAt: minute(4), signers: by(alphaParty, betaParty), final: true,
                                                                        next: { epoch: 2, profiles: profiles('sha256', [ 'Ed25519' ]) } }));
        prc.nextEpoch();

        const firstOf2      = (statements) => prc.checkpoint({ createdAt: minute(6), signers: by(alphaParty, betaParty), priceStatements: statements });
        const statementsEd  = [ statementOf(prcEd25519, 'DE*PRC*E1*3', minute(5), '0.44') ];
        const control       = { document: prc.keep('prc-epoch-2-checkpoint-0', firstOf2(statementsEd)),
                                priceStatements: prc.keepDocument('prc-epoch-2-checkpoint-0-price-statements', statementsEd) };

        /** The first checkpoint of the second epoch naming the given statements, or naming the ones of the control and given others, refused. */
        const refusedOf2 = (id, description, name, statements, reasonOf, { named = statements } = {}) => {
            const checkpoint = firstOf2(named);
            replay(id, prc, 'refused', description, PB,
                   { steps:   prc.steps({ op: 'takeCheckpoint', document: prc.keep(`prc-epoch-2-checkpoint-0-${name}`, checkpoint),
                                          priceStatements: prc.keepDocument(`prc-epoch-2-checkpoint-0-${name}-price-statements`, statements) }),
                     control, reason: reasonOf(checkpoint['@id']) });
        };

        const statementES   = statementOf(prcES256, 'DE*PRC*E1*3', minute(5), '0.44');
        refusedOf2('checkpoint-price-statement-of-an-algorithm-the-epoch-refuses', 'The first checkpoint of the second epoch, of Ed25519 alone, naming a price statement signed with ES256, given along with it: refused, every statement a checkpoint names is signed with an algorithm of its epoch. Signed with Ed25519, it is taken.',
                   'ES256', [ statementES ],
                   (checkpointId) => `The signature algorithm 'ES256' of the price statement ${statementDigestOf(statementES)} of the checkpoint '${checkpointId}' is not one of the epoch 2, Ed25519!`);

        const late = statementOf(prcEd25519, 'DE*PRC*E1*3', minute(7), '0.44');
        refusedOf2('checkpoint-price-statement-signed-after-it', 'The first checkpoint of the second epoch naming a price statement signed a minute after it was made: refused. Signed before, it is taken.',
                   'signed-after', [ late ],
                   (checkpointId) => `The price statement ${statementDigestOf(late)} was signed after the checkpoint '${checkpointId}' was made!`);

        refusedOf2('checkpoint-price-statements-not-those-it-names', 'The first checkpoint of the second epoch naming a price statement, given along with it another one, of another price: refused. Given the one it names, it is taken.',
                   'others', [ statementOf(prcEd25519, 'DE*PRC*E1*3', minute(5), '0.45') ],
                   (checkpointId) => `The price statements are not those the checkpoint '${checkpointId}' names!`, { named: statementsEd });

        const forged = { ...statementsEd[0], priceStatus: priceStatusOf('0.04') };
        refusedOf2('checkpoint-price-statement-signature', 'The first checkpoint of the second epoch naming a price statement of another price, its signature that of the price before: refused. Of the price signed, it is taken.',
                   'forged', [ forged ],
                   (checkpointId) => `The price statement ${statementDigestOf(forged)} of the checkpoint '${checkpointId}' is invalid: The signature of the price statement is invalid: The signature is invalid!`);

        // Two statements of one entity and sequence that differ: a split view, which a checkpoint does not name (12.1, 12.3).
        const otherPrice = statementOf(prcEd25519, 'DE*PRC*E1*3', minute(5), '0.45');
        const split      = inStatementOrder([ statementsEd[0], otherPrice ]);
        refusedOf2('checkpoint-price-statements-split-view', 'The first checkpoint of the second epoch naming two price statements of the EVSE E1*3, both of the sequence 0, of 0.44 and 0.45 EUR per kWh, both signed: refused, a split view. Naming the one of 0.44, it is taken.',
                   'split-view', split,
                   (checkpointId) => `The checkpoint '${checkpointId}' names two price statements 0 of the EVSE 'DE*PRC*E1*3', ${statementDigestOf(split[0])} and ${statementDigestOf(split[1])}: a split view!`);

        const ofRn2 = statementOf(prcEd25519, 'DE*PRC*E1*3', minute(5), '0.44', 'rn2');
        refusedOf2('checkpoint-price-statement-of-another-network', 'The first checkpoint of the second epoch of rn1 naming a price statement of the roaming network rn2, signed by DE*PRC: refused. Of rn1, it is taken.',
                   'rn2', [ ofRn2 ],
                   () => `The price statement ${statementDigestOf(ofRn2)} is one of the roaming network 'rn2'!`);

        // A server that does not get the statements takes the checkpoint all the same (12.3).
        replay('checkpoint-price-statements-not-given', prc, 'accepted', 'The first checkpoint of the second epoch naming a price statement, not given along with it: taken all the same, its statements unchecked.', PB,
               { steps: prc.steps({ op: 'takeCheckpoint', document: control.document }, prc.expectHead()) });

        // Given in another order than the one the checkpoint names them in: a server orders them itself (12.3).
        const two      = inStatementOrder([ statementsEd[0], statementOf(prcEd25519, 'DE*PRC*E1*4', minute(5), '0.49') ]);
        replay('checkpoint-price-statements-given-in-another-order', prc, 'accepted', 'The first checkpoint of the second epoch naming the price statements of E1*3 and E1*4, given along with it the one of E1*4 first: taken, the tree is of the statements in the order of their entities.', PB,
               { steps: prc.steps({ op: 'takeCheckpoint', document: prc.keep('prc-epoch-2-checkpoint-0-two', firstOf2(two)),
                                    priceStatements: prc.keepDocument('prc-epoch-2-checkpoint-0-two-price-statements-reversed', [ ...two ].reverse()) }, prc.expectHead()) });

        prc.takeCheckpoint(control.document, firstOf2(statementsEd), { priceStatements: control.priceStatements });
        PRC.accepted('checkpoint-price-statements-of-the-algorithm-of-the-epoch', 'The first checkpoint of the second epoch, of Ed25519 alone, naming a price statement signed with Ed25519, given along with it: taken.', PB);
    }


    // =================================================================================================================
    //  history-checkpoint-price-statement-keys: the keys the price statements a checkpoint names are signed with (12.3):
    //  a signing key of their operator for price statements, valid at signedAt, in the version of the commit of the
    //  checkpoint or of the checkpoint before
    // =================================================================================================================
    {
        const prkIdentity  = keyOf('Ed25519', seedOf('DE*PRK, identity'));
        const prkParty     = keyOf('Ed25519', seedOf('DE*PRK, party'),                 { notAfter: NOT_AFTER, usages: [ 'party' ] });
        const prkOld       = keyOf('Ed25519', seedOf('DE*PRK, price statements, old'), { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });
        const prkNew       = keyOf('Ed25519', seedOf('DE*PRK, price statements, new'), { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });
        const prkTariffs   = keyOf('Ed25519', seedOf('DE*PRK, tariffs'),               { notAfter: NOT_AFTER, usages: [ 'tariffs' ] });
        const prkShort     = keyOf('Ed25519', seedOf('DE*PRK, price statements, short'), { notAfter: minute(2), usages: [ 'priceStatements' ] });
        const prkOutsider  = keyOf('Ed25519', seedOf('DE*PRK, price statements, of nobody'));

        const prk = generatedHistory(
            'history-checkpoint-price-statement-keys',
            'The roaming network rn1 of DE*RNO and the charging station operator DE*PRK, which signs price statements with an old key it replaces by a new one in revision 2, with a key it lets sign tariffs alone, and with a key valid until two minutes after T0. Its checkpoints name price statements, given along with them (12.3).',
            { ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
              chargingStationOperators: [ { ...party('DE*PRK', { en: 'Price Keys Charging' }, [ prkIdentity ], [ prkParty, prkOld, prkTariffs, prkShort ]), created: T0, lastChange: T0 } ] },
            leader);
        histories.push(prk);
        const KB = B('12.3');

        /** A price statement of an EVSE of DE*PRK, signed with the given key: verified by node:crypto as it is made. */
        const statementOf = (key, entityId, signedAt) => {
            const unsigned  = { '@context': CONTEXTS.priceStatement, roamingNetworkId: 'rn1', entityType: 'EVSE', entityId,
                                priceStatus: parseRaw('{"prices":[{"chargingTariffId":"DE*PRK*T1","elements":[{"priceComponents":[{"type":"ENERGY","price":0.42,"stepSize":1}]}]}]}'),
                                validFrom: signedAt, sequence: 0, role: 'chargingStationOperator', signer: 'DE*PRK', signedAt, algorithm: key.algorithm, keyId: key.id };
            const statement = { ...unsigned, value: key.sign(canonical(unsigned)) };
            if (verifiesWith(key.algorithm, key.json.key, canonical(unsigned), statement.value) !== true)
                fail(`${prk.id}: node:crypto does not verify the price statement of ${entityId}`);
            return statement;
        };

        const renamedPrk = (at, en) => prk.prepare({ createdAt: at, description: `rn1: ${en}`, signers: [ alphaParty, betaParty ],
                                                     changes: [ update('RoamingNetwork', 'rn1', 'name', found(prk, 'RoamingNetwork', 'rn1', 'name'), { en }) ] });

        prk.take('prk-commit-1', renamedPrk(minute(1), 'Example of the keys of price statements'));
        prk.takeCheckpoint('prk-checkpoint-0', prk.checkpoint({ createdAt: minute(2), signers: by(alphaParty, betaParty) }));

        // DE*PRK replaces its old key for price statements by a new one.
        prk.take('prk-commit-2', prk.prepare({ createdAt: minute(3), description: 'DE*PRK replaces its key for price statements', signers: [ prkParty ],
                                               changes: [ update('ChargingStationOperator', 'DE*PRK', 'signingKeys', found(prk, 'ChargingStationOperator', 'DE*PRK', 'signingKeys'),
                                                                 inOrder([ prkParty, prkNew, prkTariffs, prkShort ])) ] }));

        /** The checkpoint of the head naming the given statements, at the given time. */
        const naming = (at, statements) => prk.checkpoint({ createdAt: at, signers: by(alphaParty, betaParty), priceStatements: statements });

        /** A refusal of the next checkpoint naming the given statements, against the one naming the control statements. */
        const refusedNaming = (id, description, at, name, statements, control, reasonOf) => {
            const checkpoint = naming(at, statements);
            replay(id, prk, 'refused', description, KB,
                   { steps:   prk.steps({ op: 'takeCheckpoint', document: prk.keep(`prk-${name}`, checkpoint),
                                          priceStatements: prk.keepDocument(`prk-${name}-price-statements`, statements) }),
                     control, reason: reasonOf(checkpoint['@id']) });
        };

        // The checkpoint 1, of revision 2: the old key is in the version of the checkpoint before, the new one in its own.
        const old1  = statementOf(prkOld, 'DE*PRK*E1*1', minute(4));
        const new1  = statementOf(prkNew, 'DE*PRK*E1*2', minute(4));
        const both  = [ old1, new1 ];
        const control1 = { document: prk.keep('prk-checkpoint-1', naming(minute(5), both)), priceStatements: prk.keepDocument('prk-checkpoint-1-price-statements', both) };

        const byOutsider = statementOf(prkOutsider, 'DE*PRK*E1*1', minute(4));
        refusedNaming('checkpoint-price-statement-key-unknown', 'A checkpoint naming a price statement signed by a key DE*PRK never had: refused. Signed with its old key, it is taken.',
                      minute(5), 'checkpoint-1-outsider', [ byOutsider, new1 ], control1,
                      (checkpointId) => `The price statement ${statementDigestOf(byOutsider)} of the checkpoint '${checkpointId}' is invalid: The key '${prkOutsider.id}' of the price statement is no signing key of the charging station operator 'DE*PRK'!`);

        const byTariffs = statementOf(prkTariffs, 'DE*PRK*E1*1', minute(4));
        refusedNaming('checkpoint-price-statement-key-of-another-usage', 'A checkpoint naming a price statement signed by a key DE*PRK lets sign charging tariffs alone: refused. Signed with its key for price statements, it is taken.',
                      minute(5), 'checkpoint-1-tariffs', [ byTariffs, new1 ], control1,
                      (checkpointId) => `The price statement ${statementDigestOf(byTariffs)} of the checkpoint '${checkpointId}' is invalid: The signing key '${prkTariffs.id}' of the charging station operator 'DE*PRK' may not sign 'priceStatements', only 'tariffs'!`);

        const byShort = statementOf(prkShort, 'DE*PRK*E1*1', minute(4));
        refusedNaming('checkpoint-price-statement-key-expired', 'A checkpoint naming a price statement signed by a key of DE*PRK two minutes after the key was valid until: refused. Signed with a key valid then, it is taken.',
                      minute(5), 'checkpoint-1-expired', [ byShort, new1 ], control1,
                      (checkpointId) => `The price statement ${statementDigestOf(byShort)} of the checkpoint '${checkpointId}' is invalid: The signing key '${prkShort.id}' of the charging station operator 'DE*PRK' is not valid at ${minute(4)}, when the price statement was signed!`);

        prk.takeCheckpoint(control1.document, naming(minute(5), both), { priceStatements: control1.priceStatements });
        replay('checkpoint-price-statement-key-of-the-checkpoint-before', prk, 'accepted', 'A checkpoint of revision 2 naming a price statement signed with the old key of DE*PRK, which revision 2 replaced, and one signed with the new key: taken, the old key is one of the version of the checkpoint before.', KB,
               { steps: prk.steps(prk.expectHead()) });

        // The checkpoint 2, of revision 3: the old key is in neither its version nor that of the checkpoint before.
        prk.take('prk-commit-3', renamedPrk(minute(6), 'Example of the keys of price statements, renamed'));
        const old2 = statementOf(prkOld, 'DE*PRK*E1*3', minute(7));
        const new2 = statementOf(prkNew, 'DE*PRK*E1*3', minute(7));
        const control2 = { document: prk.keep('prk-checkpoint-2', naming(minute(8), [ new2 ])), priceStatements: prk.keepDocument('prk-checkpoint-2-price-statements', [ new2 ]) };
        refusedNaming('checkpoint-price-statement-key-two-checkpoints-before', 'A checkpoint of revision 3 naming a price statement signed with the old key of DE*PRK, which revision 2 replaced: refused, the key is in neither the version of the checkpoint nor that of the checkpoint before. Signed with the new key, it is taken.',
                      minute(8), 'checkpoint-2-old', [ old2 ], control2,
                      (checkpointId) => `The price statement ${statementDigestOf(old2)} of the checkpoint '${checkpointId}' is invalid: The key '${prkOld.id}' of the price statement is no signing key of the charging station operator 'DE*PRK'!`);
    }


    // =================================================================================================================
    //  history-checkpoint-price-statement-algorithms: price statements of a checkpoint signed with RSA and the composite
    //  ML-DSA-44-Ed25519 of section 4, through an epoch of every algorithm and one of ML-DSA-44-Ed25519 and PS384 alone,
    //  identified with SHA-384 (12.3, 11.1)
    // =================================================================================================================
    {
        const praIdentity  = keyOf('Ed25519',           seedOf('DE*PRA, identity'));
        const praRS256     = keyOf('RS256',             seedOf('DE*PRA, price statements, RS256'),             { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });
        const praPS384     = keyOf('PS384',             seedOf('DE*PRA, price statements, PS384'),             { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });
        const praComposite = keyOf('ML-DSA-44-Ed25519', seedOf('DE*PRA, price statements, ML-DSA-44-Ed25519', 64), { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });

        const pra = generatedHistory(
            'history-checkpoint-price-statement-algorithms',
            'The roaming network rn1 of DE*RNO and the charging station operator DE*PRA, whose price statements are signed with an RS256, a PS384 and an ML-DSA-44-Ed25519 key, through two epochs: the first of every algorithm, the second of ML-DSA-44-Ed25519 and PS384 alone, identified with SHA-384. Its checkpoints name price statements, given along with them (12.3).',
            { ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
              chargingStationOperators: [ { ...party('DE*PRA', { en: 'Price Algorithms Charging' }, [ praIdentity ], [ praRS256, praPS384, praComposite ]), created: T0, lastChange: T0 } ] },
            leader);
        histories.push(pra);
        const PRA = replaysOf(pra);
        const AB  = `${B('4')}, ${B('12.3')}, ${B('11.1')}`;

        /** The unsigned price statement of an EVSE of DE*PRA, of the given key. */
        const unsignedOf = (key, entityId, signedAt) => ({ '@context': CONTEXTS.priceStatement, roamingNetworkId: 'rn1', entityType: 'EVSE', entityId,
                                                           priceStatus: parseRaw('{"prices":[{"chargingTariffId":"DE*PRA*T1","elements":[{"priceComponents":[{"type":"ENERGY","price":0.42,"stepSize":1}]}]}]}'),
                                                           validFrom: signedAt, sequence: 0, role: 'chargingStationOperator', signer: 'DE*PRA', signedAt, algorithm: key.algorithm, keyId: key.id });

        /** A price statement of an EVSE of DE*PRA, signed with the given key: verified by node:crypto as it is made. */
        const statementOf = (key, entityId, signedAt) => {
            const unsigned  = unsignedOf(key, entityId, signedAt);
            const statement = { ...unsigned, value: key.sign(canonical(unsigned)) };
            if (verifiesWith(key.algorithm, key.json.key, canonical(unsigned), statement.value) !== true)
                fail(`${pra.id}: node:crypto does not verify the price statement of ${entityId}`);
            return statement;
        };

        pra.take('pra-epoch-1-commit-1', pra.prepare({ createdAt: minute(1), description: 'rn1: Example of the algorithms of price statements', signers: [ alphaParty, betaParty ],
                                                       changes: [ update('RoamingNetwork', 'rn1', 'name', found(pra, 'RoamingNetwork', 'rn1', 'name'), { en: 'Example of the algorithms of price statements' }) ] }));

        const statements1 = [ statementOf(praRS256, 'DE*PRA*E1*1', minute(1)), statementOf(praPS384, 'DE*PRA*E1*2', minute(1)), statementOf(praComposite, 'DE*PRA*E1*3', minute(1)) ];
        pra.takeCheckpoint('pra-epoch-1-checkpoint-0', pra.checkpoint({ createdAt: minute(2), signers: by(alphaParty, betaParty), priceStatements: statements1 }),
                           { priceStatements: pra.keepDocument('pra-epoch-1-checkpoint-0-price-statements', statements1) });
        PRA.accepted('checkpoint-price-statements-RS256-PS384-ML-DSA-44-Ed25519', 'A checkpoint of the first epoch, of every algorithm, naming price statements signed with RS256, PS384 and ML-DSA-44-Ed25519, given along with it: taken, each signature verified.', AB);

        pra.takeCheckpoint('pra-epoch-1-checkpoint-1', pra.checkpoint({ createdAt: minute(3), signers: by(alphaParty, betaParty), final: true,
                                                                        next: { epoch: 2, profiles: profiles('sha384', [ 'ML-DSA-44-Ed25519', 'PS384' ]) } }));
        pra.nextEpoch();

        // The first checkpoint of the second epoch, signed by Alpha and Beta with Ed25519, of the epoch before (11.3).
        const firstOf2   = (statements) => pra.checkpoint({ createdAt: minute(5), signers: by(alphaParty, betaParty), priceStatements: statements });
        const statements2 = [ statementOf(praPS384, 'DE*PRA*E1*4', minute(4)), statementOf(praComposite, 'DE*PRA*E1*5', minute(4)) ];
        const control    = { document: pra.keep('pra-epoch-2-checkpoint-0', firstOf2(statements2)),
                             priceStatements: pra.keepDocument('pra-epoch-2-checkpoint-0-price-statements', statements2) };

        const refusedOf2 = (id, description, name, statements, reasonOf) => {
            const checkpoint = firstOf2(statements);
            replay(id, pra, 'refused', description, AB,
                   { steps:   pra.steps({ op: 'takeCheckpoint', document: pra.keep(`pra-epoch-2-checkpoint-0-${name}`, checkpoint),
                                          priceStatements: pra.keepDocument(`pra-epoch-2-checkpoint-0-${name}-price-statements`, statements) }),
                     control, reason: reasonOf(checkpoint['@id']) });
        };

        const rs256 = statementOf(praRS256, 'DE*PRA*E1*4', minute(4));
        refusedOf2('checkpoint-price-statement-RS256-the-epoch-refuses', 'The first checkpoint of the second epoch, of ML-DSA-44-Ed25519 and PS384 alone, naming a price statement signed with RS256: refused. Signed with PS384, it is taken.',
                   'RS256', [ rs256, statements2[1] ],
                   (checkpointId) => `The signature algorithm 'RS256' of the price statement ${statementDigestOf(rs256)} of the checkpoint '${checkpointId}' is not one of the epoch 2, ML-DSA-44-Ed25519, PS384!`);

        // The ML-DSA-44 component of the signature the statement of the control carries (held, so deterministic), the
        // Ed25519 one of another input: the statement is the same, its digest too, its signature not.
        const composite  = statements2[1];
        const halfSigned = { ...composite, value: Buffer.concat([ Buffer.from(composite.value, 'base64').subarray(0, 2420),
                                                                  praComposite.pair.parts(`${canonical(unsignedOf(praComposite, 'DE*PRA*E1*5', minute(4)))} `)[1] ]).toString('base64') };
        refusedOf2('checkpoint-price-statement-ML-DSA-44-Ed25519-Ed25519-invalid', 'The first checkpoint of the second epoch naming a price statement signed with ML-DSA-44-Ed25519, its ML-DSA-44 component valid, its Ed25519 one of another input: refused, a composite signature is valid only where both components are. Signed as it is, it is taken.',
                   'composite-half', [ statements2[0], halfSigned ],
                   (checkpointId) => `The price statement ${statementDigestOf(halfSigned)} of the checkpoint '${checkpointId}' is invalid: The signature of the price statement is invalid: The signature is invalid!`);

        pra.takeCheckpoint(control.document, firstOf2(statements2), { priceStatements: control.priceStatements });
        PRA.accepted('checkpoint-price-statements-of-the-algorithms-of-the-epoch', 'The first checkpoint of the second epoch, of ML-DSA-44-Ed25519 and PS384 alone and identified with SHA-384, naming a price statement signed with PS384 and one signed with ML-DSA-44-Ed25519: taken.', AB);
    }


    // =================================================================================================================
    //  history-checkpoint-status-statements: the status statements a checkpoint names, given along with it (12.6):
    //  the tree of their digests, their network, chains, times and signatures by a key of their operator for status
    //  statements
    // =================================================================================================================
    {
        const stsIdentity = keyOf('Ed25519', seedOf('DE*STS, identity'));
        const stsEd25519  = keyOf('Ed25519', seedOf('DE*STS, status statements, Ed25519'), { notAfter: NOT_AFTER, usages: [ 'statusStatements' ] });
        const stsES256    = keyOf('ES256',   seedOf('DE*STS, status statements, ES256'),   { notAfter: NOT_AFTER, usages: [ 'statusStatements' ] });
        const stsPrices   = keyOf('Ed25519', seedOf('DE*STS, price statements'),           { notAfter: NOT_AFTER, usages: [ 'priceStatements' ] });
        const stsNobody   = keyOf('Ed25519', seedOf('DE*STS, status statements, of nobody'), { notAfter: NOT_AFTER, usages: [ 'statusStatements' ] });

        const sts = generatedHistory(
            'history-checkpoint-status-statements',
            'The roaming network rn1 of DE*RNO and the charging station operator DE*STS, whose status statements are signed with an Ed25519 and an ES256 key, through two epochs: the first of every algorithm, the second of Ed25519 alone. Its checkpoints name status statements, given along with them (12.6).',
            { ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
              chargingStationOperators: [ { ...party('DE*STS', { en: 'Status Charging' }, [ stsIdentity ], [ stsEd25519, stsES256, stsPrices ]), created: T0, lastChange: T0 } ] },
            leader);
        histories.push(sts);
        const STS = replaysOf(sts);
        const SB  = `${B('12.6')}, ${B('12.2')}`;
        quoted(SPEC, 'of status statements taken since the previous checkpoint (`signedAt` ≤ `createdAt`), ordered by `(entityType,', 'that a checkpoint names the status statements signed until it was made');
        quoted(SPEC, 'with an algorithm of the epoch of the checkpoint (11.1), and MUST refuse the checkpoint with them otherwise.', 'that the status statements a checkpoint names are signed with an algorithm of its epoch');

        /** A status statement of an EVSE of DE*STS, signed with the given key: verified by node:crypto as it is made. */
        const statusOf = (key, entityId, signedAt, status, { roamingNetworkId = 'rn1', sequence = 0, previous } = {}) => {
            const unsigned  = { '@context': CONTEXTS.statusStatement, roamingNetworkId, entityType: 'EVSE', entityId, status,
                                validFrom: signedAt, sequence, ...(previous === undefined ? {} : { previous }), role: 'chargingStationOperator', signer: 'DE*STS', signedAt, algorithm: key.algorithm, keyId: key.id };
            const statement = { ...unsigned, value: key.sign(canonical(unsigned)) };
            if (verifiesWith(key.algorithm, key.json.key, canonical(unsigned), statement.value) !== true)
                fail(`${sts.id}: node:crypto does not verify the status statement of ${entityId}`);
            return statement;
        };

        const renamedSts = (at, en) => sts.prepare({ createdAt: at, description: `rn1: ${en}`, signers: [ alphaParty, betaParty ],
                                                     changes: [ update('RoamingNetwork', 'rn1', 'name', found(sts, 'RoamingNetwork', 'rn1', 'name'), { en }) ] });

        sts.take('sts-commit-1', renamedSts(minute(1), 'Example of status statements'));
        const statements0 = [ statusOf(stsES256, 'DE*STS*E1*1', minute(1), 'available'), statusOf(stsEd25519, 'DE*STS*E1*2', minute(1), 'charging') ];
        sts.takeCheckpoint('sts-checkpoint-0', sts.checkpoint({ createdAt: minute(2), signers: by(alphaParty, betaParty), statusStatements: statements0 }),
                           { statusStatements: sts.keepDocument('sts-checkpoint-0-status-statements', statements0) });
        STS.accepted('checkpoint-status-statements-of-Ed25519-and-ES256', 'A checkpoint naming a status statement signed with ES256 and one signed with Ed25519, given along with it: taken, each signature verified.', SB);

        sts.take('sts-commit-2', renamedSts(minute(3), 'Example of status statements, continued'));

        const naming     = (statements) => sts.checkpoint({ createdAt: minute(6), signers: by(alphaParty, betaParty), statusStatements: statements });
        const statusesEd = [ statusOf(stsEd25519, 'DE*STS*E1*3', minute(5), 'charging') ];
        const control    = { document: sts.keep('sts-checkpoint-1', naming(statusesEd)),
                             statusStatements: sts.keepDocument('sts-checkpoint-1-status-statements', statusesEd) };

        /** The checkpoint 1 naming the given statements, or naming the ones of the control and given others, refused. */
        const refused1 = (id, description, name, statements, reasonOf, { named = statements } = {}) => {
            const checkpoint = naming(named);
            replay(id, sts, 'refused', description, SB,
                   { steps:   sts.steps({ op: 'takeCheckpoint', document: sts.keep(`sts-checkpoint-1-${name}`, checkpoint),
                                          statusStatements: sts.keepDocument(`sts-checkpoint-1-${name}-status-statements`, statements) }),
                     control, reason: reasonOf(checkpoint['@id']) });
        };

        refused1('checkpoint-status-statements-not-those-it-names', 'A checkpoint naming a status statement, given along with it another one, of another status: refused. Given the one it names, it is taken.',
                 'others', [ statusOf(stsEd25519, 'DE*STS*E1*3', minute(5), 'available') ],
                 (checkpointId) => `The status statements are not those the checkpoint '${checkpointId}' names!`, { named: statusesEd });

        const forged = { ...statusesEd[0], status: 'available' };
        refused1('checkpoint-status-statement-signature', 'A checkpoint naming a status statement of another status, its signature that of the status before: refused. Of the status signed, it is taken.',
                 'forged', [ forged ],
                 (checkpointId) => `The status statement ${statementDigestOf(forged)} of the checkpoint '${checkpointId}' is invalid: The signature of the status statement is invalid: The signature is invalid!`);

        // Two statements of one entity and sequence that differ: a split view, which a checkpoint does not name (12.2, 12.6).
        const split = inStatusOrder([ statusesEd[0], statusOf(stsEd25519, 'DE*STS*E1*3', minute(5), 'available') ]);
        refused1('checkpoint-status-statements-split-view', 'A checkpoint naming two status statements of the EVSE E1*3, both of the sequence 0, charging and available, both signed: refused, a split view. Naming the one of charging, it is taken.',
                 'split-view', split,
                 (checkpointId) => `The checkpoint '${checkpointId}' names two status statements 0 of the EVSE 'DE*STS*E1*3', ${statementDigestOf(split[0])} and ${statementDigestOf(split[1])}: a split view!`);

        const ofRn2 = statusOf(stsEd25519, 'DE*STS*E1*3', minute(5), 'charging', { roamingNetworkId: 'rn2' });
        refused1('checkpoint-status-statement-of-another-network', 'A checkpoint of rn1 naming a status statement of the roaming network rn2, signed by DE*STS: refused. Of rn1, it is taken.',
                 'rn2', [ ofRn2 ],
                 () => `The status statement ${statementDigestOf(ofRn2)} is one of the roaming network 'rn2'!`);

        const late = statusOf(stsEd25519, 'DE*STS*E1*3', minute(7), 'charging');
        refused1('checkpoint-status-statement-signed-after-it', 'A checkpoint naming a status statement signed a minute after it was made: refused, a checkpoint names the status statements signed until it was made. Signed before, it is taken.',
                 'signed-after', [ late ],
                 (checkpointId) => `The status statement ${statementDigestOf(late)} was signed after the checkpoint '${checkpointId}' was made!`);

        const byPrices = statusOf(stsPrices, 'DE*STS*E1*3', minute(5), 'charging');
        refused1('checkpoint-status-statement-key-of-another-usage', 'A checkpoint naming a status statement signed with a key of DE*STS for price statements alone: refused, its key is one that may sign status statements. Signed with one, it is taken.',
                 'key-of-another-usage', [ byPrices ],
                 (checkpointId) => `The status statement ${statementDigestOf(byPrices)} of the checkpoint '${checkpointId}' is invalid: The signing key '${stsPrices.id}' of the charging station operator 'DE*STS' may not sign 'statusStatements', only 'priceStatements'!`);

        const byNobody = statusOf(stsNobody, 'DE*STS*E1*3', minute(5), 'charging');
        refused1('checkpoint-status-statement-key-unknown', 'A checkpoint naming a status statement signed with a key DE*STS does not name: refused. Signed with a key of DE*STS, it is taken.',
                 'key-unknown', [ byNobody ],
                 (checkpointId) => `The status statement ${statementDigestOf(byNobody)} of the checkpoint '${checkpointId}' is invalid: The key '${stsNobody.id}' of the status statement is no signing key of the charging station operator 'DE*STS'!`);

        // A server that does not get the statements takes the checkpoint all the same (12.6, as 12.3).
        replay('checkpoint-status-statements-not-given', sts, 'accepted', 'A checkpoint naming a status statement, not given along with it: taken all the same, its statements unchecked.', SB,
               { steps: sts.steps({ op: 'takeCheckpoint', document: control.document }, sts.expectHead()) });

        // Given in another order than the one the checkpoint names them in: a server orders them itself.
        const two = inStatusOrder([ statusesEd[0], statusOf(stsES256, 'DE*STS*E1*4', minute(5), 'available') ]);
        replay('checkpoint-status-statements-given-in-another-order', sts, 'accepted', 'A checkpoint naming the status statements of E1*3 and E1*4, given along with it the one of E1*4 first: taken, the tree is of the statements in the order of their entities.', SB,
               { steps: sts.steps({ op: 'takeCheckpoint', document: sts.keep('sts-checkpoint-1-two', naming(two)),
                                    statusStatements: sts.keepDocument('sts-checkpoint-1-two-status-statements-reversed', [ ...two ].reverse()) }, sts.expectHead()) });

        // Of one entity, two sequences: ordered by their sequences.
        const first = statusOf(stsEd25519, 'DE*STS*E1*3', minute(4), 'available');
        const chain = [ statusOf(stsEd25519, 'DE*STS*E1*3', minute(5), 'charging', { sequence: 1, previous: statementDigestOf(first) }), first ];
        replay('checkpoint-status-statements-of-one-entity', sts, 'accepted', 'A checkpoint naming two status statements of the EVSE E1*3, of the sequences 0 and 1, the second naming the first as previous, given along with it the one of 1 first: taken, the tree is of the statements in the order of their sequences.', SB,
               { steps: sts.steps({ op: 'takeCheckpoint', document: sts.keep('sts-checkpoint-1-chain', naming(chain)),
                                    statusStatements: sts.keepDocument('sts-checkpoint-1-chain-status-statements', chain) }, sts.expectHead()) });

        sts.takeCheckpoint(control.document, naming(statusesEd), { statusStatements: control.statusStatements });
        STS.accepted('checkpoint-status-statements-of-Ed25519', 'A checkpoint naming a status statement signed with Ed25519, given along with it: taken.', SB);

        // The second epoch, of Ed25519 alone: the status statements its first checkpoint names are signed with Ed25519 (11.1).
        const SA = `${SB}, ${B('11.1')}`;
        sts.take('sts-commit-3', renamedSts(minute(7), 'Example of status statements in two epochs'));
        sts.takeCheckpoint('sts-checkpoint-2', sts.checkpoint({ createdAt: minute(8), signers: by(alphaParty, betaParty), final: true,
                                                                next: { epoch: 2, profiles: profiles('sha256', [ 'Ed25519' ]) } }));
        sts.nextEpoch();

        const firstOf2  = (statements) => sts.checkpoint({ createdAt: minute(10), signers: by(alphaParty, betaParty), statusStatements: statements });
        const statusEd2 = [ statusOf(stsEd25519, 'DE*STS*E1*3', minute(9), 'available', { sequence: 1, previous: statementDigestOf(statusesEd[0]) }) ];
        const control2  = { document: sts.keep('sts-epoch-2-checkpoint-0', firstOf2(statusEd2)),
                            statusStatements: sts.keepDocument('sts-epoch-2-checkpoint-0-status-statements', statusEd2) };

        const statusES2  = [ statusOf(stsES256, 'DE*STS*E1*3', minute(9), 'available', { sequence: 1, previous: statementDigestOf(statusesEd[0]) }) ];
        const refusedES2 = firstOf2(statusES2);
        replay('checkpoint-status-statement-of-an-algorithm-the-epoch-refuses', sts, 'refused', 'The first checkpoint of the second epoch, of Ed25519 alone, naming a status statement signed with ES256, given along with it: refused, every statement a checkpoint names is signed with an algorithm of its epoch. Signed with Ed25519, it is taken.', SA,
               { steps:   sts.steps({ op: 'takeCheckpoint', document: sts.keep('sts-epoch-2-checkpoint-0-ES256', refusedES2),
                                      statusStatements: sts.keepDocument('sts-epoch-2-checkpoint-0-ES256-status-statements', statusES2) }),
                 control: control2,
                 reason:  `The signature algorithm 'ES256' of the status statement ${statementDigestOf(statusES2[0])} of the checkpoint '${refusedES2['@id']}' is not one of the epoch 2, Ed25519!` });

        sts.takeCheckpoint(control2.document, firstOf2(statusEd2), { statusStatements: control2.statusStatements });
        STS.accepted('checkpoint-status-statements-of-the-algorithm-of-the-epoch', 'The first checkpoint of the second epoch, of Ed25519 alone, naming a status statement signed with Ed25519, given along with it: taken.', SA);
    }


    // =================================================================================================================
    //  history-checkpoint-status-statement-keys: the keys the status statements a checkpoint names are signed with
    //  (12.6, as 12.3): a signing key of their operator for status statements, valid at signedAt, in the version of the
    //  commit of the checkpoint or of the checkpoint before; of RS256, ML-DSA-44-Ed25519 and PS256 (4)
    // =================================================================================================================
    {
        const sksIdentity  = keyOf('Ed25519',           seedOf('DE*SKS, identity'));
        const sksParty     = keyOf('Ed25519',           seedOf('DE*SKS, party'),                                     { notAfter: NOT_AFTER, usages: [ 'party' ] });
        const sksOld       = keyOf('RS256',             seedOf('DE*SKS, status statements, old, RS256'),             { notAfter: NOT_AFTER, usages: [ 'statusStatements' ] });
        const sksNew       = keyOf('ML-DSA-44-Ed25519', seedOf('DE*SKS, status statements, new, ML-DSA-44-Ed25519', 64), { notAfter: NOT_AFTER, usages: [ 'statusStatements' ] });
        const sksShort     = keyOf('PS256',             seedOf('DE*SKS, status statements, short, PS256'),           { notAfter: minute(2), usages: [ 'statusStatements' ] });

        const sks = generatedHistory(
            'history-checkpoint-status-statement-keys',
            'The roaming network rn1 of DE*RNO and the charging station operator DE*SKS, which signs status statements with an old RS256 key it replaces by a new ML-DSA-44-Ed25519 key in revision 2, and with a PS256 key valid until two minutes after T0. Its checkpoints name status statements, given along with them (12.6).',
            { ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
              chargingStationOperators: [ { ...party('DE*SKS', { en: 'Status Keys Charging' }, [ sksIdentity ], [ sksParty, sksOld, sksShort ]), created: T0, lastChange: T0 } ] },
            leader);
        histories.push(sks);
        const KB = `${B('12.6')}, ${B('12.3')}, ${B('4')}`;

        /** A status statement of an EVSE of DE*SKS, signed with the given key: verified by node:crypto as it is made. */
        const statusOf = (key, entityId, signedAt, status) => {
            const unsigned  = { '@context': CONTEXTS.statusStatement, roamingNetworkId: 'rn1', entityType: 'EVSE', entityId, status,
                                validFrom: signedAt, sequence: 0, role: 'chargingStationOperator', signer: 'DE*SKS', signedAt, algorithm: key.algorithm, keyId: key.id };
            const statement = { ...unsigned, value: key.sign(canonical(unsigned)) };
            if (verifiesWith(key.algorithm, key.json.key, canonical(unsigned), statement.value) !== true)
                fail(`${sks.id}: node:crypto does not verify the status statement of ${entityId}`);
            return statement;
        };

        const renamedSks = (at, en) => sks.prepare({ createdAt: at, description: `rn1: ${en}`, signers: [ alphaParty, betaParty ],
                                                     changes: [ update('RoamingNetwork', 'rn1', 'name', found(sks, 'RoamingNetwork', 'rn1', 'name'), { en }) ] });

        sks.take('sks-commit-1', renamedSks(minute(1), 'Example of the keys of status statements'));
        sks.takeCheckpoint('sks-checkpoint-0', sks.checkpoint({ createdAt: minute(2), signers: by(alphaParty, betaParty) }));

        // DE*SKS replaces its old RS256 key for status statements by a new ML-DSA-44-Ed25519 one.
        sks.take('sks-commit-2', sks.prepare({ createdAt: minute(3), description: 'DE*SKS replaces its key for status statements', signers: [ sksParty ],
                                               changes: [ update('ChargingStationOperator', 'DE*SKS', 'signingKeys', found(sks, 'ChargingStationOperator', 'DE*SKS', 'signingKeys'),
                                                                 inOrder([ sksParty, sksNew, sksShort ])) ] }));

        /** The checkpoint of the head naming the given statements, at the given time. */
        const naming = (at, statements) => sks.checkpoint({ createdAt: at, signers: by(alphaParty, betaParty), statusStatements: statements });

        /** A refusal of the next checkpoint naming the given statements, against the one naming the control statements. */
        const refusedNaming = (id, description, at, name, statements, control, reasonOf) => {
            const checkpoint = naming(at, statements);
            replay(id, sks, 'refused', description, KB,
                   { steps:   sks.steps({ op: 'takeCheckpoint', document: sks.keep(`sks-${name}`, checkpoint),
                                          statusStatements: sks.keepDocument(`sks-${name}-status-statements`, statements) }),
                     control, reason: reasonOf(checkpoint['@id']) });
        };

        // The checkpoint 1, of revision 2: the old key is in the version of the checkpoint before, the new one in its own.
        const old1  = statusOf(sksOld, 'DE*SKS*E1*1', minute(4), 'available');
        const new1  = statusOf(sksNew, 'DE*SKS*E1*2', minute(4), 'charging');
        const both  = [ old1, new1 ];
        const control1 = { document: sks.keep('sks-checkpoint-1', naming(minute(5), both)), statusStatements: sks.keepDocument('sks-checkpoint-1-status-statements', both) };

        const byShort = statusOf(sksShort, 'DE*SKS*E1*1', minute(4), 'available');
        refusedNaming('checkpoint-status-statement-key-expired', 'A checkpoint naming a status statement signed with a PS256 key of DE*SKS two minutes after the key was valid until: refused. Signed with a key valid then, it is taken.',
                      minute(5), 'checkpoint-1-expired', [ byShort, new1 ], control1,
                      (checkpointId) => `The status statement ${statementDigestOf(byShort)} of the checkpoint '${checkpointId}' is invalid: The signing key '${sksShort.id}' of the charging station operator 'DE*SKS' is not valid at ${minute(4)}, when the status statement was signed!`);

        sks.takeCheckpoint(control1.document, naming(minute(5), both), { statusStatements: control1.statusStatements });
        replay('checkpoint-status-statement-key-of-the-checkpoint-before', sks, 'accepted', 'A checkpoint of revision 2 naming a status statement signed with the old RS256 key of DE*SKS, which revision 2 replaced, and one signed with the new ML-DSA-44-Ed25519 key: taken, the old key is one of the version of the checkpoint before.', KB,
               { steps: sks.steps(sks.expectHead()) });

        // The checkpoint 2, of revision 3: the old key is in neither its version nor that of the checkpoint before.
        sks.take('sks-commit-3', renamedSks(minute(6), 'Example of the keys of status statements, renamed'));
        const old2 = statusOf(sksOld, 'DE*SKS*E1*3', minute(7), 'available');
        const new2 = statusOf(sksNew, 'DE*SKS*E1*3', minute(7), 'available');
        const control2 = { document: sks.keep('sks-checkpoint-2', naming(minute(8), [ new2 ])), statusStatements: sks.keepDocument('sks-checkpoint-2-status-statements', [ new2 ]) };
        refusedNaming('checkpoint-status-statement-key-two-checkpoints-before', 'A checkpoint of revision 3 naming a status statement signed with the old RS256 key of DE*SKS, which revision 2 replaced: refused, the key is in neither the version of the checkpoint nor that of the checkpoint before. Signed with the new key, it is taken.',
                      minute(8), 'checkpoint-2-old', [ old2 ], control2,
                      (checkpointId) => `The status statement ${statementDigestOf(old2)} of the checkpoint '${checkpointId}' is invalid: The key '${sksOld.id}' of the status statement is no signing key of the charging station operator 'DE*SKS'!`);

        sks.takeCheckpoint(control2.document, naming(minute(8), [ new2 ]), { statusStatements: control2.statusStatements });
        replay('checkpoint-status-statement-key-new', sks, 'accepted', 'A checkpoint of revision 3 naming a status statement signed with the new ML-DSA-44-Ed25519 key of DE*SKS: taken.', KB,
               { steps: sks.steps(sks.expectHead()) });
    }


    // =================================================================================================================
    //  history-merges: deterministic three-way merges, element-by-element array merges, and merge refusals (5.3, 5.4)
    // =================================================================================================================
    {
        const mrgGenesis = {
            ...networkOf(rnoOf([ [ alphaParty, alphaIdentity ], [ betaParty, betaIdentity ] ])),
            chargingStationOperators: [ {
                ...party('DE*GEF', { en: 'GraphDefined Charging Solutions' }, [ gefIdentity ], [ gefParty, gefInfrastructure ]),
                chargingPools: [ {
                    '@id':        'DE*GEF*P1',
                    name:         { en: 'Jena Pool 1' },
                    chargingStations: [ {
                        '@id':      'DE*GEF*S1',
                        EVSEs: [
                            { '@id': 'DE*GEF*E1*1', created: T0, lastChange: T0 },
                            { '@id': 'DE*GEF*E1*2', created: T0, lastChange: T0 },
                            { '@id': 'DE*GEF*E1*3', created: T0, lastChange: T0 },
                        ],
                        created:    T0,
                        lastChange: T0,
                    } ],
                    created:      T0,
                    lastChange:   T0,
                } ],
                EVSEGroups: [ {
                    '@id':        'DE*GEF*EG1',
                    EVSEIds:      [ 'DE*GEF*E1*1' ],
                    created:      T0,
                    lastChange:   T0,
                } ],
                created:      T0,
                lastChange:   T0,
            } ],
        };

        const mrg = generatedHistory(
            'history-merges',
            'Deterministic three-way merges (5.3): concurrent property updates arriving in either order, element-by-element array merges on EVSEIds, and refused malformed or conflicting merge commits.',
            mrgGenesis,
            leader
        );
        histories.push(mrg);
        const MRG_BASIS = B('5.3');

        // The versions of the history by the @id of their commits, of which the merge control calculates every merge.
        const mVersions = new Map();
        const versionOf = (prepared) => { mVersions.set(prepared.commit['@id'], prepared); return prepared; };

        // The merge of two tips as the merge control calculates it: its changes, compared with what they lead to.
        const mergeOf = (leftPrepared, rightPrepared) => {
            const merge = mergeControl(mVersions, leftPrepared.commit['@id'], rightPrepared.commit['@id']);
            if (merge.changes === undefined)
                fail(`history-merges: ${leftPrepared.commit['@id']} and ${rightPrepared.commit['@id']} conflict: ${merge.conflicts.join(' ')}`);
            return merge;
        };

        const makeChildCommit = (parentPrepared, { createdAt, description: what, changes, signers }) => {
            const after = checkEffective(applied(parentPrepared.content, changes, createdAt));
            const cs    = {
                roamingNetworkId:  'rn1',
                createdAt,
                description:       { en: what },
                changes,
                beforeETags:       eTagsOf(parentPrepared.content).slice(0, 2),
                afterETags:        eTagsOf(after).slice(0, 2),
            };
            const csId      = changeSetIdOf(cs);
            const signedCS  = { '@id': csId, ...cs };
            const rawCommit = {
                roamingNetworkId:  'rn1',
                revision:          parentPrepared.commit.revision + 1,
                eTags:             eTagsOf(after),
                parentIds:         [ parentPrepared.commit['@id'] ],
                changeSet: {
                    ...signedCS,
                    signatures: signers.map(key => ({
                        algorithm:  key.algorithm,
                        keyId:      key.id,
                        value:      key.sign(changeSetSignatureInput(signedCS, { algorithm: key.algorithm, keyId: key.id })),
                    })),
                },
            };
            const identified = { '@id': commitIdOf(rawCommit, 'sha256'), ...rawCommit };
            return versionOf({
                commit:   signRoleOnCommit(identified, [ { key: alphaParty } ], createdAt),
                content:  after,
            });
        };

        // The merge commit of two tips, its changes those of the merge control, or the given ones of a merge commit refused.
        const makeMergeCommit = (leftPrepared, rightPrepared, givenChanges, { parentIds, csSignatures, commitSignatures } = {}) => {
            const createdAt   = leftPrepared.content.lastChange >= rightPrepared.content.lastChange
                                    ? leftPrepared.content.lastChange
                                    : rightPrepared.content.lastChange;
            const merge        = givenChanges === undefined ? mergeOf(leftPrepared, rightPrepared) : undefined;
            const mergeChanges = givenChanges ?? merge.changes;
            const mergedAfter  = checkEffective(applied(leftPrepared.content, mergeChanges, createdAt));
            if (merge !== undefined) {
                const entities = flatten(mergedAfter);
                for (const [ key, target ] of merge.targets)
                    if (canonical(entities.get(key)?.own) !== canonical(target))
                        fail(`history-merges: the changes of the merge control lead to another ${key.replace('\u0000', ' ')} than it merged`);
            }
            const pIds        = parentIds ?? [ leftPrepared.commit['@id'], rightPrepared.commit['@id'] ];
            const mergeCsId   = `merge-${sha256(utf8(`${pIds[0]}+${pIds[1]}`)).slice(0, 32)}`;
            const mergeCS     = {
                '@id':             mergeCsId,
                roamingNetworkId:  'rn1',
                createdAt,
                description:       { en: 'Merge' },
                changes:           mergeChanges,
                beforeETags:       eTagsOf(leftPrepared.content).slice(0, 2),
                afterETags:        eTagsOf(mergedAfter).slice(0, 2),
                ...(csSignatures === undefined ? {} : { signatures: csSignatures }),
            };
            const rawMerge = {
                roamingNetworkId:  'rn1',
                revision:          Math.max(leftPrepared.commit.revision, rightPrepared.commit.revision) + 1,
                eTags:             eTagsOf(mergedAfter),
                parentIds:         pIds,
                changeSet:         mergeCS,
            };
            const identified = { '@id': commitIdOf(rawMerge, 'sha256'), ...rawMerge };
            return {
                commit:   commitSignatures === undefined ? identified : { ...identified, signatures: commitSignatures(identified, createdAt) },
                content:  mergedAfter,
            };
        };

        const mRoot = versionOf({ commit: JSON.parse(mrg.documents.genesis).commit, content: JSON.parse(mrg.documents.genesis).roamingNetwork });

        // Branch pair 1: concurrent property updates on DE*GEF (`dataSource` at rev 1 vs `homepage` at rev 2 so canonical order is deterministic: rev 2 first!)
        const mBranchHomepage1 = makeChildCommit(mRoot, {
            createdAt:    minute(1),
            description:  'Set DE*GEF homepage',
            changes:      [ update('ChargingStationOperator', 'DE*GEF', 'homepage', null, 'https://gef.example.org') ],
            signers:      [ gefParty ],
        });
        const mBranchLeft2 = makeChildCommit(mBranchHomepage1, {
            createdAt:    minute(2),
            description:  'Refine DE*GEF homepage',
            changes:      [ update('ChargingStationOperator', 'DE*GEF', 'homepage', 'https://gef.example.org', 'https://charging.gef.example.org') ],
            signers:      [ gefParty ],
        });
        const mBranchRight1 = makeChildCommit(mRoot, {
            createdAt:    minute(3),
            description:  'Set DE*GEF dataSource',
            changes:      [ update('ChargingStationOperator', 'DE*GEF', 'dataSource', null, 'https://api.gef.example.org/poi') ],
            signers:      [ gefParty ],
        });

        // Left is mBranchLeft2 (revision 2), Right is mBranchRight1 (revision 1): merge applies Right's dataSource onto Left
        const mMergeClean = makeMergeCommit(mBranchLeft2, mBranchRight1);

        mrg.keep('branch-home-1',  mBranchHomepage1);
        mrg.keep('branch-left-2',  mBranchLeft2);
        mrg.keep('branch-right-1', mBranchRight1);

        replay('merge-concurrent-properties-auto', mrg, 'accepted',
               'Concurrent non-conflicting branches (revision 2 updating homepage vs revision 1 updating dataSource) merge automatically to the exact deterministic merge commit.',
               MRG_BASIS,
               { steps: [
                   { op: 'fromSnapshot', document: 'genesis' },
                   { op: 'append', document: 'branch-home-1' },
                   { op: 'append', document: 'branch-left-2' },
                   { op: 'append', document: 'branch-right-1' },
                   expectHeadOf(mrg, mMergeClean),
               ] });

        // Symmetric 1-commit branches off genesis (both revision 1, ordered by lower @id) for arrival-order independence:
        const [ symLeft, symRight ] = mBranchHomepage1.commit['@id'] < mBranchRight1.commit['@id']
            ? [ mBranchHomepage1, mBranchRight1 ]
            : [ mBranchRight1, mBranchHomepage1 ];
        const mMergeSymmetric = makeMergeCommit(symLeft, symRight);

        replay('merge-concurrent-properties-reversed-arrival', mrg, 'accepted',
               'Two concurrent revision-1 branches off genesis arriving in either order auto-merge to the exact same deterministic merge commit @id and ETags.',
               MRG_BASIS,
               { steps: [
                   { op: 'fromSnapshot', document: 'genesis' },
                   { op: 'append', document: symRight === mBranchRight1 ? 'branch-right-1' : 'branch-home-1' },
                   { op: 'append', document: symRight === mBranchRight1 ? 'branch-home-1' : 'branch-right-1' },
                   expectHeadOf(mrg, mMergeSymmetric),
               ] });

        // Branch pair 2: element-by-element array merge on EVSEGroup.EVSEIds
        const mArr1 = makeChildCommit(mRoot, {
            createdAt:    minute(1),
            description:  'Add DE*GEF*E1*2 to EG1',
            changes:      [ { kind: 'AddElement', entityType: 'EVSEGroup', entityId: 'DE*GEF*EG1', elementPath: [ { propertyName: 'EVSEIds', elementId: 'DE*GEF*E1*2' } ], newValue: 'DE*GEF*E1*2' } ],
            signers:      [ gefInfrastructure ],
        });
        const mArrLeft2 = makeChildCommit(mArr1, {
            createdAt:    minute(2),
            description:  'Set EG1 dataSource',
            changes:      [ update('EVSEGroup', 'DE*GEF*EG1', 'dataSource', null, 'https://gef.example.org/groups') ],
            signers:      [ gefInfrastructure ],
        });
        const mArrRight1 = makeChildCommit(mRoot, {
            createdAt:    minute(2),
            description:  'Add DE*GEF*E1*3 to EG1',
            changes:      [ { kind: 'AddElement', entityType: 'EVSEGroup', entityId: 'DE*GEF*EG1', elementPath: [ { propertyName: 'EVSEIds', elementId: 'DE*GEF*E1*3' } ], newValue: 'DE*GEF*E1*3' } ],
            signers:      [ gefInfrastructure ],
        });
        const mMergeArray = makeMergeCommit(mArrLeft2, mArrRight1);

        const batchClean   = mrg.keepDocument('batch-merge-clean', [ mBranchHomepage1.commit, mBranchLeft2.commit, mBranchRight1.commit, mMergeClean.commit ]);
        const batchArray   = mrg.keepDocument('batch-merge-array', [ mArr1.commit, mArrLeft2.commit, mArrRight1.commit, mMergeArray.commit ]);

        replay('merge-element-by-element-evse-ids-batch', mrg, 'accepted',
               'Batch sync of two branches concurrently adding distinct EVSEIds to EVSEGroup DE*GEF*EG1 and their explicit deterministic merge commit.',
               MRG_BASIS,
               { steps: [
                   { op: 'fromSnapshot', document: 'genesis' },
                   { op: 'append', document: batchArray },
                   expectHeadOf(mrg, mMergeArray),
               ] });

        // Refused merge commits (all compared against valid batchClean or signed merge control)
        // Its changes those of the merge of the tips in the other order: refused for that order alone.
        const mMergeReversed = makeMergeCommit(mBranchRight1, mBranchLeft2, mergeControl(mVersions, mBranchRight1.commit['@id'], mBranchLeft2.commit['@id'], { reversed: true }).changes,
                                               { parentIds: [ mBranchRight1.commit['@id'], mBranchLeft2.commit['@id'] ] });
        const batchReversed = mrg.keepDocument('batch-merge-reversed-parents', [ mBranchHomepage1.commit, mBranchLeft2.commit, mBranchRight1.commit, mMergeReversed.commit ]);

        replay('merge-refused-reversed-parents', mrg, 'refused',
               'A merge commit naming revision 1 before revision 2 in parentIds (violating canonical parent order): refused.',
               MRG_BASIS,
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchReversed } ],
                 control: batchClean,
                 reason: 'does not name its parents in their order' });

        const mMergeSignedCS = makeMergeCommit(mBranchLeft2, mBranchRight1, undefined, { csSignatures: [ { algorithm: 'Ed25519', keyId: gefParty.id, value: gefParty.sign('merge') } ] });
        const batchSignedCS = mrg.keepDocument('batch-merge-signed-cs', [ mBranchHomepage1.commit, mBranchLeft2.commit, mBranchRight1.commit, mMergeSignedCS.commit ]);

        replay('merge-refused-signed-changeSet', mrg, 'refused',
               'A merge commit whose changeSet carries a signature: the change set of a merge is never signed.',
               MRG_BASIS,
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchSignedCS } ],
                 control: batchClean,
                 reason: 'is signed, which the change set of a merge never is!' });

        const forgedChanges = [ update('ChargingStationOperator', 'DE*GEF', 'dataSource', null, 'https://tampered.gef.example.org/poi') ];
        if (canonical(forgedChanges) === canonical(mergeOf(mBranchLeft2, mBranchRight1).changes))
            fail('history-merges: the forged merge is the merge of its parents');
        const mMergeForged = makeMergeCommit(mBranchLeft2, mBranchRight1, forgedChanges);
        const batchForged = mrg.keepDocument('batch-merge-forged-cs', [ mBranchHomepage1.commit, mBranchLeft2.commit, mBranchRight1.commit, mMergeForged.commit ]);

        replay('merge-refused-forged-changeSet', mrg, 'refused',
               'A merge commit whose changeSet introduces an unmerged value instead of the deterministic three-way merge of its parents: refused.',
               MRG_BASIS,
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchForged } ],
                 control: batchClean,
                 reason: 'is not the merge of its parents!' });

        const mMergeSignedCommit = makeMergeCommit(mBranchLeft2, mBranchRight1, undefined, { commitSignatures: (identified, createdAt) => signRoleOnCommit(identified, [ { key: alphaParty } ], createdAt).signatures });
        const mMergeNamingCSSigs = {
            ...mMergeSignedCommit.commit,
            signatures: [ { ...mMergeSignedCommit.commit.signatures[0], changeSetSignatures: [] } ],
        };
        const batchSignedMerge = mrg.keepDocument('batch-merge-signed-commit', [ mBranchHomepage1.commit, mBranchLeft2.commit, mBranchRight1.commit, mMergeSignedCommit.commit ]);
        const batchNamingMerge = mrg.keepDocument('batch-merge-naming-cs-sigs', [ mBranchHomepage1.commit, mBranchLeft2.commit, mBranchRight1.commit, mMergeNamingCSSigs ]);

        replay('merge-refused-signature-names-changeSetSignatures', mrg, 'refused',
               'A merge commit carrying a commit signature that names changeSetSignatures: a merge commit changeSet has no signatures.',
               B('5.4'),
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchNamingMerge } ],
                 control: batchSignedMerge,
                 reason: "A signature of a merge commit must not name the property 'changeSetSignatures'!" });

        // Conflicting branches (both set homepage to different URLs) with a merge commit claiming to resolve them; its control
        // is the same batch without the merge commit, the two branches standing side by side
        const mConflictRight1 = makeChildCommit(mRoot, {
            createdAt:    minute(3),
            description:  'Conflicting DE*GEF homepage',
            changes:      [ update('ChargingStationOperator', 'DE*GEF', 'homepage', null, 'https://conflict.gef.example.org') ],
            signers:      [ gefParty ],
        });
        const conflictOf = mergeControl(mVersions, mBranchLeft2.commit['@id'], mConflictRight1.commit['@id']).conflicts
                               ?? fail('history-merges: the conflicting branches merge');
        const mMergeOfConflicting = makeMergeCommit(mBranchLeft2, mConflictRight1, [
            update('ChargingStationOperator', 'DE*GEF', 'homepage', 'https://charging.gef.example.org', 'https://conflict.gef.example.org'),
        ]);
        const batchConflicting = mrg.keepDocument('batch-merge-conflicting', [ mBranchHomepage1.commit, mBranchLeft2.commit, mConflictRight1.commit, mMergeOfConflicting.commit ]);
        const batchConflictingBranches = mrg.keepDocument('batch-conflicting-branches', [ mBranchHomepage1.commit, mBranchLeft2.commit, mConflictRight1.commit ]);

        replay('merge-refused-conflicting-branches', mrg, 'refused',
               'A merge commit attempting to merge two branches that changed the same property differently without authorization: refused as conflicting.',
               MRG_BASIS,
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchConflicting } ],
                 control: batchConflictingBranches,
                 reason: `merges conflicting commits: ${conflictOf.join(' ')}` });

        // A key one branch removed or let expire carries no change set of the other branch into the merge (5.3; csharp-
        // review 3, through an older version): the other branch sets the dataSource of EG1 with the signing key of DE*GEF
        // for infrastructure, which was valid where it was made. Its merge commit is the three-way merge passing over the
        // conflict of the key, refused; its control the same batch without it, the branches side by side.
        const tipsInOrder  = (a, b) => a.commit.revision > b.commit.revision || (a.commit.revision === b.commit.revision && a.commit['@id'] < b.commit['@id']) ? [ a, b ] : [ b, a ];
        const gefKeysAt0   = mRoot.content.chargingStationOperators[0].signingKeys;
        const mByInfra     = makeChildCommit(mRoot, {
            createdAt:    minute(2),
            description:  'Set EG1 dataSource, signed with the key for infrastructure',
            changes:      [ update('EVSEGroup', 'DE*GEF*EG1', 'dataSource', null, 'https://gef.example.org/eg1') ],
            signers:      [ gefInfrastructure ],
        });
        mrg.keep('branch-by-infrastructure-key', mByInfra);

        const keyConflict = (name, description, keys) => {
            const keysChanged = makeChildCommit(mRoot, {
                createdAt:    minute(1),
                description,
                changes:      [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', gefKeysAt0, keys) ],
                signers:      [ gefParty ],
            });
            const [ first, second ] = tipsInOrder(keysChanged, mByInfra);
            const conflicts = mergeControl(mVersions, first.commit['@id'], second.commit['@id']).conflicts
                                  ?? fail(`history-merges: ${name}: the branches merge`);
            const passedOver = makeMergeCommit(first, second, mergeControl(mVersions, first.commit['@id'], second.commit['@id'], { revokedKeys: false }).changes);
            return {
                conflicts,
                refused:  mrg.keepDocument(`batch-${name}-merged`, [ keysChanged.commit, mByInfra.commit, passedOver.commit ]),
                control:  mrg.keepDocument(`batch-${name}`,        [ keysChanged.commit, mByInfra.commit ]),
            };
        };

        const keyRemoved = keyConflict('key-removed', 'DE*GEF renews its signing key for infrastructure', inOrder([ gefRenewed, gefParty ]));
        replay('merge-refused-key-removed-on-the-other-branch', mrg, 'refused',
               'One branch renews the signing key of DE*GEF for infrastructure, the other sets the dataSource of EG1 signed with the key removed: a merge commit merging them is refused, the key removed carries no change set into the merge.',
               `${MRG_BASIS}; csharp-review 3`,
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: keyRemoved.refused } ],
                 control: keyRemoved.control,
                 reason: `merges conflicting commits: ${keyRemoved.conflicts.join(' ')}` });

        const gefInfrastructureExpiring = keyOf('Ed25519', seedOf('DE*GEF, infrastructure'), { notAfter: minute(1.5), usages: [ 'infrastructure' ] });
        if (gefInfrastructureExpiring.id !== gefInfrastructure.id)
            fail('history-merges: the key for infrastructure expiring is another key');
        const keyExpired = keyConflict('key-expired', 'DE*GEF lets its signing key for infrastructure expire', inOrder([ gefInfrastructureExpiring, gefParty ]));
        replay('merge-refused-key-expired-on-the-other-branch', mrg, 'refused',
               'One branch lets the signing key of DE*GEF for infrastructure expire before the other one sets the dataSource of EG1 signed with it: a merge commit merging them is refused, the key expired carries no change set into the merge.',
               `${MRG_BASIS}; csharp-review 3`,
               { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: keyExpired.refused } ],
                 control: keyExpired.control,
                 reason: `merges conflicting commits: ${keyExpired.conflicts.join(' ')}` });

        // The merge commits refused, given commit by commit, and by a head selection as well.
        const mergeDocs    = { left: 'branch-left-2', right: 'branch-right-1' };
        const mergeBefore  = [ 'branch-home-1', mergeDocs.left, mergeDocs.right ];
        const mergeControlDocument = mrg.keep('merge-clean', mMergeClean);
        const mergeRefused = (id, description, basis, name, prepared, more = {}) =>
            refusedAfter(id, description, basis, { history: mrg, commits: mergeBefore, document: mrg.keep(name, prepared), control: mergeControlDocument, ...more });
        const mergeMade = (change) => {
            const raw = change(copyOf(without(mMergeClean.commit, '@id', 'signatures')));
            return { commit: { '@id': commitIdOf(raw, 'sha256'), ...raw } };
        };
        mergeRefused('merge-parents-reversed', 'A merge commit naming revision 1 before revision 2: its parents are named in canonical order. In that order, it is taken.', MRG_BASIS, 'merge-reversed-parents', mMergeReversed, { replayed: false, reason: undefined, headReason: id => ({ csharp: `The merge commit '${id}' does not name its parents in their order: the higher revision first, the lower identification among equal ones!`, typescript: `The parents of the merge commit '${id}' are not in canonical commit order!` }) });
        mergeRefused('merge-change-set-signed', 'A merge commit whose change set carries a signature: the change set of a merge is never signed. Without it, it is taken.', MRG_BASIS, 'merge-signed-cs', mMergeSignedCS, { replayed: false, reason: undefined, headReason: id => ({ csharp: `The commit '${id}' has no signed change set to add signatures to!`, typescript: `The change set of the merge commit '${id}' is signed, which the change set of a merge never is!` }) });
        mergeRefused('merge-forged', 'A merge commit introducing a value of neither parent: it is not the merge of its parents. The merge of them is taken.', MRG_BASIS, 'merge-forged-cs', mMergeForged, { replayed: false, reason: undefined, headReason: id => `The merge commit '${id}' is not the merge of its parents!` });
        mergeRefused('merge-signature-names-change-set-signatures', 'A merge commit, a signature of it naming signatures of its change set, which has none.', B('5.4'), 'merge-naming-cs-sigs', mMergeNamingCSSigs, { replayed: false, reason: undefined, headReason: "A signature of a merge commit must not name the property 'changeSetSignatures'!" });
        mergeRefused('merge-revision-skipped', 'A merge commit of the revisions 2 and 1 naming the revision 4: its revision is one more than the higher one of its parents. Of the revision 3, it is taken.', B('5.2; 5.3'), 'merge-revision-4', mergeMade(commit => ({ ...commit, revision: 4 })), { reason: id => ({ csharp: `The commit has the revision 4, not the one after its parents, 3!`, typescript: `The commit '${id}' has the revision 4, not 3!` }), headReason: id => ({ csharp: `The commit has the revision 4, not the one after its parents, 3!`, typescript: `The merge commit '${id}' has revision 4, not 3!` }) });
        mergeRefused('merge-revision-after-the-lower-parent', 'A merge commit of the revisions 2 and 1 naming the revision 2, one more than the lower one. Of the revision 3, it is taken.', B('5.2; 5.3'), 'merge-revision-2', mergeMade(commit => ({ ...commit, revision: 2 })), { reason: id => ({ csharp: `The commit has the revision 2, not the one after its parents, 3!`, typescript: `The commit '${id}' has the revision 2, not 3!` }), headReason: id => ({ csharp: `The commit has the revision 2, not the one after its parents, 3!`, typescript: `The merge commit '${id}' has revision 2, not 3!` }) });
        mergeRefused('merge-parent-twice', 'A merge commit naming revision 2 twice as its parents.', B('5.2; 5.3'), 'merge-parent-twice', mergeMade(commit => ({ ...commit, parentIds: [ commit.parentIds[0], commit.parentIds[0] ] })), { reason: 'A commit must not name a parent twice.' });
        mergeRefused('merge-of-three', 'A merge commit naming three parents, the genesis besides the two: a merge has two. Of the two, it is taken.', B('5.2; 5.3'), 'merge-of-three', mergeMade(commit => ({ ...commit, parentIds: [ ...commit.parentIds, mRoot.commit['@id'] ] })), { reason: { csharp: 'A commit has at most two parents.', typescript: 'A commit has one parent, or two for a merge!' } });
        mergeRefused('merge-change-set-of-other-parents', 'A merge commit whose change set is identified by other parents. By its own ones, it is taken.', MRG_BASIS, 'merge-cs-of-other-parents', mergeMade(commit => ({ ...commit, changeSet: { ...commit.changeSet, '@id': `merge-${'ab'.repeat(16)}` } })), { reason: id => `The merge commit '${id}' is not the merge of its parents!` });
        mergeRefused('merge-change-set-identified-by-content', 'A merge commit whose change set is identified by its content, not as the one of a merge, by its parents. By its parents, it is taken.', `${MRG_BASIS}; ${B('4')}`, 'merge-cs-by-content',
                     mergeMade(commit => ({ ...commit, changeSet: { ...commit.changeSet, '@id': changeSetIdOf(without(commit.changeSet, '@id')) } })), { reason: id => `The merge commit '${id}' is not the merge of its parents!`, headReason: id => ({ csharp: `The merge commit '${id}' is not the merge of its parents!`, typescript: `of the merge commit '${id}' is not a merge change set!` }) });
        mergeRefused('merge-described-otherwise', 'A merge commit whose change set is described as "Merged", not "Merge": every server makes the same merge commit. As "Merge", it is taken.', MRG_BASIS, 'merge-described-otherwise', mergeMade(commit => ({ ...commit, changeSet: { ...commit.changeSet, description: { en: 'Merged' } } })), { reason: id => `The merge commit '${id}' is not the merge of its parents!` });
        mergeRefused('merge-of-an-ancestor', 'A merge commit of revision 2 and of revision 1 it follows, its change set without changes: only tips are merged, and none follows another. The merge of the two branches is taken.', MRG_BASIS, 'merge-of-an-ancestor', makeMergeCommit(mBranchLeft2, mBranchHomepage1, []), { reason: id => `The merge commit '${id}' merges an ancestor with its descendant!` });
        mrg.keep('conflict-right-1', mConflictRight1);
        const conflictBefore = [ 'branch-home-1', mergeDocs.left, 'conflict-right-1' ];
        headRefused('merge-conflicting', 'A merge commit of two branches that changed the same property differently: they conflict, and no commit merges them. Without it, both are tips.', MRG_BASIS,
                    { history: mrg, commits: [ ...conflictBefore, mrg.keep('merge-conflicting', mMergeOfConflicting) ], control: { commits: conflictBefore }, reason: `merges conflicting commits: ${conflictOf.join(' ')}` });

        // ---- Virtual merge bases (5.3): two commits X and Y after the genesis, a commit after each, and each commit after
        //      one of them merged with the other one of them: X and Y are both followed by both merges, and none of them by
        //      the other. The merge of the merges is calculated of X and Y merged first. A server taking one of them alone
        //      as the merge base, or the genesis, would come to another merge, or to none.
        const tipsMerged = (a, b, more) => { const [ first, second ] = tipsInOrder(a, b); return versionOf(makeMergeCommit(first, second, undefined, more)); };
        const childOf    = (parent, at, description, changes, signers = [ gefParty ]) => makeChildCommit(parent, { createdAt: minute(at), description, changes, signers });
        const homepage   = (from, to) => to === undefined ? unset('ChargingStationOperator', 'DE*GEF', 'homepage', from) : update('ChargingStationOperator', 'DE*GEF', 'homepage', from ?? null, to);
        const batchOf    = (name, ...prepared) => mrg.keepDocument(`batch-virtual-${name}`, prepared.map(({ commit }) => commit));
        const crossed    = (x, y, xNext, yNext) => ({ commits: [ x, y, xNext, yNext ], first: tipsMerged(xNext, y), second: tipsMerged(x, yNext) });
        const bestOf     = (a, b, ...expected) => {
            const bestIds = bestCommonAncestorsOf(mVersions, a.commit['@id'], b.commit['@id']);
            if (canonical([ ...bestIds ].sort()) !== canonical(expected.map(({ commit }) => commit['@id']).sort()))
                fail(`history-merges: ${bestIds.join(' and ')} are the best common ancestors, not the ones meant`);
        };
        const virtualMerged = (id, description, name, commits, a, b) => {
            const merged = tipsMerged(a, b);
            replay(`merge-virtual-${id}`, mrg, 'accepted', `${description} The server merges both merges by itself.`, MRG_BASIS,
                   { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchOf(name, ...commits) }, expectHeadOf(mrg, merged) ] });
            replay(`merge-virtual-${id}-given`, mrg, 'accepted', `${description} The merge of both merges is given along.`, MRG_BASIS,
                   { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchOf(`${name}-merged`, ...commits, merged) }, expectHeadOf(mrg, merged) ] });
            return merged;
        };
        // The merge given of two merges that conflict: the changes given are those a server mistaken about the merge base makes.
        const virtualRefused = (id, description, name, commits, a, b, changesOf, { reason } = {}) => {
            const [ first, second ] = tipsInOrder(a, b);
            const { conflicts }     = mergeControl(mVersions, first.commit['@id'], second.commit['@id']);
            if (reason === undefined && conflicts === undefined)
                fail(`history-merges: merge-virtual-refused-${id}: the tips merge`);
            const forged = makeMergeCommit(first, second, changesOf(first, second));
            replay(`merge-virtual-refused-${id}`, mrg, 'refused', description, MRG_BASIS,
                   { steps: [ { op: 'fromSnapshot', document: 'genesis' }, { op: 'append', document: batchOf(`${name}-merged`, ...commits, forged) } ],
                     control: batchOf(name, ...commits), reason: reason ?? `merges conflicting commits: ${conflicts.join(' ')}` });
        };

        // Of properties: X and Y change one each, the commits after them the same ones again.
        const SITE = 'https://gef.example.org', API = 'https://api.gef.example.org';
        const source = (from, to) => update('ChargingStationOperator', 'DE*GEF', 'dataSource', from ?? null, to);
        const xSite  = childOf(mRoot, 4, 'X: the homepage of DE*GEF', [ homepage(undefined, `${SITE}/1`) ]);
        const yAPI   = childOf(mRoot, 5, 'Y: the data source of DE*GEF', [ source(undefined, `${API}/1`) ]);
        const props  = crossed(xSite, yAPI, childOf(xSite, 6, 'After X: another homepage', [ homepage(`${SITE}/1`, `${SITE}/2`) ]), childOf(yAPI, 7, 'After Y: another data source', [ source(`${API}/1`, `${API}/2`) ]));
        bestOf(props.first, props.second, xSite, yAPI);
        virtualMerged('of-properties', 'X sets the homepage, Y the data source, and each is changed again: one merge has the second homepage, the other the second data source, their merge both.',
                      'of-properties', [ ...props.commits, props.first, props.second ], props.first, props.second);
        virtualRefused('of-properties-first-values', 'The same, given with a merge of both merges that keeps the homepage or data source of the first one.', 'of-properties-kept', [ ...props.commits, props.first, props.second ],
                       props.first, props.second, () => [], { reason: 'is not the merge of its parents!' });

        // Of elements: X and Y add one EVSE each to a group, the one of X is removed again.
        const groupChange = (kind, id) => ({ kind, entityType: 'EVSEGroup', entityId: 'DE*GEF*EG1', elementPath: [ { propertyName: 'EVSEIds', elementId: id } ], ...(kind === 'AddElement' ? { newValue: id } : { oldValue: id }) });
        const x2     = childOf(mRoot, 4, 'X: DE*GEF*E1*2 joins EG1', [ groupChange('AddElement', 'DE*GEF*E1*2') ], [ gefInfrastructure ]);
        const y3     = childOf(mRoot, 5, 'Y: DE*GEF*E1*3 joins EG1', [ groupChange('AddElement', 'DE*GEF*E1*3') ], [ gefInfrastructure ]);
        const elems  = crossed(x2, y3, childOf(x2, 6, 'After X: DE*GEF*E1*2 leaves EG1', [ update('EVSEGroup', 'DE*GEF*EG1', 'EVSEIds', [ 'DE*GEF*E1*1', 'DE*GEF*E1*2' ], [ 'DE*GEF*E1*1' ]) ], [ gefInfrastructure ]),
                                       childOf(y3, 7, 'After Y: the data source of EG1', [ update('EVSEGroup', 'DE*GEF*EG1', 'dataSource', null, `${API}/groups`) ], [ gefInfrastructure ]));
        bestOf(elems.first, elems.second, x2, y3);
        const elemsMerged = virtualMerged('of-elements', 'X and Y add an EVSE each to a group, and the one of X leaves it again: X and Y merged have both, so it was removed, not never added, and the merge has it no more.',
                      'of-elements', [ ...elems.commits, elems.first, elems.second ], elems.first, elems.second);
        if (canonical(elemsMerged.content.chargingStationOperators[0].EVSEGroups[0].EVSEIds) !== canonical([ 'DE*GEF*E1*1', 'DE*GEF*E1*3' ]))
            fail('history-merges: merge-virtual-of-elements merges other EVSEs');

        // A property X and Y changed differently: the merge base has a conflict marker there, no value of a version.
        const xA     = childOf(mRoot, 4, 'X: the homepage A', [ homepage(undefined, `${SITE}/a`) ]);
        const yB     = childOf(mRoot, 5, 'Y: the homepage B', [ homepage(undefined, `${SITE}/b`) ]);
        const marked = crossed(xA, yB, childOf(xA, 6, 'After X: no homepage', [ homepage(`${SITE}/a`) ]), childOf(yB, 7, 'After Y: no homepage', [ homepage(`${SITE}/b`) ]));
        bestOf(marked.first, marked.second, xA, yB);
        const siteOf = ({ content }) => content.chargingStationOperators[0].homepage;
        virtualRefused('property-marker', 'X and Y set different homepages, and each is removed again: one merge has the homepage of Y, the other the one of X. X and Y conflict, so their merge base has a conflict marker, and both merges conflict; a server taking X alone as the base would merge them.',
                       'property-marker', [ ...marked.commits, marked.first, marked.second ], marked.first, marked.second, (first, second) => [ homepage(siteOf(first), siteOf(second)) ]);
        const agreed = childOf(marked.second, 8, 'After the second merge: the homepage B', [ homepage(siteOf(marked.second), siteOf(marked.first)) ]);
        virtualMerged('property-marker-agreed', 'X and Y set different homepages, and each is removed again, but a commit after the second merge sets the homepage the first one has: both have the same, whatever the merge base has.',
                      'property-marker-agreed', [ ...marked.commits, marked.first, marked.second, agreed ], marked.first, agreed);

        // An entity X removed and Y changed: the merge base has the conflict marker of the entity as a whole.
        const E3     = [ 'ChargingStation', 'DE*GEF*S1' ];
        const evseOf = ({ content }) => content.chargingStationOperators[0].chargingPools[0].chargingStations[0].EVSEs.find(evse => evse['@id'] === 'DE*GEF*E1*3');
        const evse3  = (more) => ({ '@id': 'DE*GEF*E1*3', ...more, created: T0 });
        const ofInfrastructure = (parent, at, description, changes) => childOf(parent, at, description, changes, [ gefInfrastructure ]);
        const xGone  = ofInfrastructure(mRoot, 4, 'X: DE*GEF*E1*3 is removed', [ remove('EVSE', 'DE*GEF*E1*3', evseOf(mRoot), E3) ]);
        const yPower = ofInfrastructure(mRoot, 5, 'Y: DE*GEF*E1*3 at 50 kW', [ update('EVSE', 'DE*GEF*E1*3', 'maxPower', null, 50000) ]);
        const whole  = crossed(xGone, yPower, ofInfrastructure(xGone, 6, 'After X: DE*GEF*E1*3 at 50 kW', [ add('EVSE', evse3({ maxPower: 50000 }), E3) ]),
                                              ofInfrastructure(yPower, 7, 'After Y: DE*GEF*E1*3 is removed', [ remove('EVSE', 'DE*GEF*E1*3', evseOf(yPower), E3) ]));
        bestOf(whole.first, whole.second, xGone, yPower);
        const again  = (name, more) => ofInfrastructure(whole.second, 8, `After the second merge: DE*GEF*E1*3 ${name}`, [ add('EVSE', evse3(more), E3) ]);
        const other  = again('at 150 kW', { maxPower: 150000 }), alike = again('at 50 kW', { maxPower: 50000 });
        virtualRefused('entity-marker', 'X removes an EVSE, Y changes its power, the commits after them do the other thing, and after the second merge it is added at another power: X and Y conflict at the EVSE as a whole, so both merges conflict there.',
                       'entity-marker', [ ...whole.commits, whole.first, whole.second, other ], whole.first, other, (first, second) => [ update('EVSE', 'DE*GEF*E1*3', 'maxPower', evseOf(first).maxPower, evseOf(second).maxPower) ]);
        virtualMerged('entity-marker-agreed', 'X removes an EVSE, Y changes its power, the commits after them do the other thing, and after the second merge it is added as the first one has it: both have the same, whatever the merge base has.',
                      'entity-marker-agreed', [ ...whole.commits, whole.first, whole.second, alike ], whole.first, alike);
        const beside = again('at 50 kW, its data source given', { maxPower: 50000, dataSource: `${API}/evses` });
        virtualRefused('entity-marker-one-property', 'The same, the EVSE added with a data source besides: the versions differ in a property one of them alone has, which no common ancestor had. A marker of the whole entity is not merged property by property.',
                       'entity-marker-one-property', [ ...whole.commits, whole.first, whole.second, beside ], whole.first, beside, (first, second) => [ update('EVSE', 'DE*GEF*E1*3', 'dataSource', evseOf(first).dataSource ?? null, evseOf(second).dataSource ?? null) ].filter(change => change.newValue !== null));

        // Three best common ancestors, the third with a change of its own that one of the merges changed again.
        const zName  = ofInfrastructure(mRoot, 6, 'Z: the data source of the pool', [ update('ChargingPool', 'DE*GEF*P1', 'dataSource', null, `${API}/pools/1`) ]);
        const three  = [ props.first, props.second ].map(merge => tipsMerged(merge, zName));
        const zAgain = ofInfrastructure(three[0], 9, 'After the first merge with Z: another data source of the pool', [ update('ChargingPool', 'DE*GEF*P1', 'dataSource', `${API}/pools/1`, `${API}/pools/2`) ]);
        bestOf(zAgain, three[1], xSite, yAPI, zName);
        virtualMerged('of-three', 'Three commits X, Y and Z after the genesis, both merges having all of them: the merge base is X and Y merged, and that with Z. The data source of Z is changed again after one of them.',
                      'of-three', [ ...props.commits, zName, props.first, props.second, ...three, zAgain ], zAgain, three[1]);

        // The key of a change set, named by one of two best common ancestors, the second one in their order: removed by the
        // other branch, it carries no change set into the merge.
        const xKey   = childOf(mRoot, 4, 'X: DE*GEF renews its signing key for infrastructure', [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', gefKeysAt0, inOrder([ gefRenewed, gefInfrastructure, gefParty ])) ]);
        const yFirst = (() => { for (let n = 1; ; n++) { const y = childOf(mRoot, 5, `Y: the data source of DE*GEF, ${n}`, [ source(undefined, `${API}/1`) ]); if (y.commit['@id'] < xKey.commit['@id']) return y; mVersions.delete(y.commit['@id']); } })();
        const keyed  = crossed(xKey, yFirst, childOf(xKey, 6, 'After X: the data source of EG1, signed with the renewed key', [ update('EVSEGroup', 'DE*GEF*EG1', 'dataSource', null, `${API}/groups`) ], [ gefRenewed ]),
                                             childOf(yFirst, 7, 'After Y: another data source', [ source(`${API}/1`, `${API}/2`) ]));
        bestOf(keyed.first, keyed.second, xKey, yFirst);
        const keyGone = childOf(keyed.second, 8, 'After the second merge: the renewed key is removed', [ update('ChargingStationOperator', 'DE*GEF', 'signingKeys', keyed.second.content.chargingStationOperators[0].signingKeys, inOrder([ gefInfrastructure, gefParty ])) ]);
        virtualRefused('key-removed', 'X adds a signing key, with which a change set of the first merge is signed, and which a commit after the second merge removes. X, not Y, names it: a best common ancestor does, so its change set is not carried into the merge.',
                       'key-removed', [ ...keyed.commits, keyed.first, keyed.second, keyGone ], keyed.first, keyGone,
                       (first, second) => mergeControl(mVersions, first.commit['@id'], second.commit['@id'], { revokedKeys: false }).changes);
    }

    // Every document a replay names is one of its history, and the control of a refusal another than the one refused.
    for (const vector of replays) {
        const documents = histories.find(history => history.id === vector.history).documents;
        const controlStep = vector.control === undefined ? undefined
                          : typeof vector.control === 'string' ? { ...vector.steps.at(-1), document: vector.control } : { ...vector.steps.at(-1), ...vector.control };
        for (const step of [ ...vector.steps, ...(controlStep === undefined ? [] : [ controlStep ]) ])
            for (const name of [ step.document, step.priceStatements, step.statusStatements ].filter(Boolean))
                if (documents[name] === undefined)
                    fail(`${vector.id}: no document ${name} in ${vector.history}`);
        const takes = (step) => [ step.document, step.priceStatements, step.statusStatements ].map(name => name === undefined ? undefined : documents[name]);
        if (controlStep !== undefined && takes(controlStep).every((document, index) => document === takes(vector.steps.at(-1))[index]))
            fail(`${vector.id}: the refused step is its control`);
    }

    for (const vector of anchoredSnapshots)
        for (const name of [ vector.document, ...(vector.control === undefined ? [] : [ vector.control.document ]) ])
            if (anchored.documents[name] === undefined)
                fail(`${vector.id}: no document ${name} in ${vector.history}`);


    for (const vector of headSelections) {
        const documents = histories.find(history => history.id === vector.history).documents;
        const named     = ({ root, commits, checkpoints = [], attestations }) => [ root, ...commits, ...checkpoints, ...(attestations === undefined ? [] : [ attestations ]) ];
        for (const name of [ ...named(vector), ...named({ ...vector, ...vector.control }) ])
            if (documents[name] === undefined)
                fail(`${vector.id}: no document ${name} in ${vector.history}`);
        if (vector.control !== undefined && canonical(named({ ...vector, ...vector.control }).map(name => documents[name])) === canonical(named(vector).map(name => documents[name])))
            fail(`${vector.id}: what is refused is its control`);
    }

    // Which tip leads, calculated a second time of the documents of the history alone, every signature verified.
    for (const vector of headSelections.filter(vector => vector.expected === 'accepted')) {
        const result = headSelectionControl(vector, histories.find(history => history.id === vector.history).documents);
        if (canonical(result) !== canonical(vector.result))
            fail(`control: ${vector.id} gives ${canonical(result)}, not ${canonical(vector.result)}`);
    }


    return vectorFile(
        'WWCP POI 3 SPECIFICATION.md, sections 4, 5, 7, 8.5, 10 and 11 (libs/WWCP_POI/SPECIFICATION.md)',
        'Small histories the generator made and signed, with the Ed25519 keys of section 6 and keys of seeds of its own (Ed25519, Ed448, ES256 after RFC 6979): their documents as JSON text, to be read as POI reads JSON, and replays taking them step by step. A replay "accepted" takes every step; one "refused" takes every step but its last, which it refuses (naming "reason", where both implementations word it alike), and takes "control" in place of the last one, the document refused but for what the replay is about (or, an object, the fields of the last step it gives otherwise, e.g. a checkpoint and the "priceStatements" or "statusStatements" given along with it, 12.3, 12.6). Anchored snapshots: a snapshot of the head or of a checkpoint another server gives, a history started from it only anchored in the trust anchor at the time "at" (10.5, Anchored); a refusal takes its "control", the snapshot, the trust anchor and the time with what it changes given otherwise. Head selections: branching DAGs with conflicting tips evaluated at "at" (5.3, Conflicting tips and quorum-anchored head selection), "result" the head and the ranked tips; one refused gives in "control" its "root", "commits" or "checkpoints" otherwise, as they are taken.',
        { histories:          ids(histories.map(history => ({ id: history.id, description: history.description, documents: history.documents })), 'histories'),
          replays:            ids(replays, 'replays'),
          anchoredSnapshots:  ids(anchoredSnapshots, 'anchoredSnapshots'),
          headSelections:     ids(headSelections, 'headSelections') });

}


export { signedHistories };
