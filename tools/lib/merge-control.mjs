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

import { fail, without } from './config.mjs';
import { canonical } from './encoding.mjs';


// =====================================================================================================================
//  The control of a merge (5.3): the merge base of two tips, and the changes of their merge commit or their conflicts,
//  calculated of the versions alone, as far as the histories of the generator need it
// =====================================================================================================================
//
// As MergeChanges, TryMergeElements and PropertyChanges of WWCP_POI3 (RoamingNetwork.Merge.cs, POIElements.cs) calculate
// it, in their order and their words: the entities of the first version in their order, then those only the second one
// has; property by property, absent being a value of its own; an array of identified elements both changed merged
// element by element; before it, the conflicts of keys a branch removed or let expire. What no history of the generator
// needs is not calculated, but refused by `fail`: preconditions, the certified signing keys of the roaming network
// operator, entities added, removed or moved by a tip, identifications compared otherwise than as texts. A history
// needing one of them makes it here first. Several best common ancestors form a virtual merge base (MergeVirtual). Every property is taken as one a change set may change (ChangeableProperties of WWCP_POI3).
// What the changes lead to, the applier of the generator calculates; `targets` are the own properties of the entities
// they change as the merge has them, to compare it with.

/** The children a change set addresses on their own, by the entity type embedding them: their key and their type. */
const MERGE_CHILDREN = {
    RoamingNetwork:                    [ [ 'operator', 'RoamingNetworkOperator' ], [ 'chargingStationOperators', 'ChargingStationOperator' ],
                                         [ 'chargingStationManufacturers', 'ChargingStationManufacturer' ], [ 'eMobilityProviders', 'EMobilityProvider' ],
                                         [ 'gridOperators', 'GridOperator' ], [ 'parkingOperators', 'ParkingOperator' ],
                                         [ 'energyMeterManufacturers', 'EnergyMeterManufacturer' ],
                                         [ 'transparencySoftwareManufacturers', 'TransparencySoftwareManufacturer' ],
                                         [ 'conformityAssessmentBodies', 'ConformityAssessmentBody' ] ],
    ChargingStationOperator:           [ [ 'chargingTariffTemplates', 'ChargingTariffTemplate' ], [ 'chargingTariffs', 'ChargingTariff' ],
                                         [ 'EVSETemplates', 'EVSETemplate' ], [ 'chargingStationTemplates', 'ChargingStationTemplate' ],
                                         [ 'chargingPoolTemplates', 'ChargingPoolTemplate' ], [ 'energyMeterTemplates', 'EnergyMeterTemplate' ],
                                         [ 'chargingPools', 'ChargingPool' ], [ 'EVSEGroups', 'EVSEGroup' ], [ 'chargingStationGroups', 'ChargingStationGroup' ],
                                         [ 'chargingPoolGroups', 'ChargingPoolGroup' ], [ 'chargingTariffGroups', 'ChargingTariffGroup' ],
                                         [ 'energyMeterGroups', 'EnergyMeterGroup' ], [ 'chargingTariffOffers', 'ChargingTariffOffer' ],
                                         [ 'parkingSpaces', 'ParkingSpace' ] ],
    ChargingStationManufacturer:       [ [ 'chargingStationModels', 'ChargingStationModel' ] ],
    EnergyMeterManufacturer:           [ [ 'energyMeterModels', 'EnergyMeterModel' ] ],
    TransparencySoftwareManufacturer:  [ [ 'transparencySoftware', 'TransparencySoftware' ] ],
    ConformityAssessmentBody:          [ [ 'certificates', 'ConformityCertificate' ] ],
    ChargingPool:                      [ [ 'chargingStations', 'ChargingStation' ] ],
    ChargingStation:                   [ [ 'EVSEs', 'EVSE' ] ],
    EMobilityProvider:                 [ [ 'EVSEGroups', 'EVSEGroup' ], [ 'chargingStationGroups', 'ChargingStationGroup' ],
                                         [ 'chargingPoolGroups', 'ChargingPoolGroup' ], [ 'chargingTariffOffers', 'ChargingTariffOffer' ] ],
    GridOperator:                      [ [ 'energyMeterTemplates', 'EnergyMeterTemplate' ], [ 'gridConnectionPoints', 'GridConnectionPoint' ],
                                         [ 'energyMeterGroups', 'EnergyMeterGroup' ] ],
    ParkingOperator:                   [ [ 'parkingGarages', 'ParkingGarage' ], [ 'parkingSpaceTemplates', 'ParkingSpaceTemplate' ],
                                         [ 'parkingSpaces', 'ParkingSpace' ], [ 'parkingSensors', 'ParkingSensor' ],
                                         [ 'parkingSpaceGroups', 'ParkingSpaceGroup' ], [ 'parkingProducts', 'ParkingProduct' ] ],
};

/** Properties whose order is content: changed and merged as a whole (the keys of a party, templateIds, treeHashAlgorithms, urls). */
const AS_A_WHOLE      = [ 'signingKeys', 'identityKeys', 'templateIds', 'treeHashAlgorithms', 'urls' ];

/** The parties of a version, in the order of Parties of WWCP_POI3: the roaming network operator, then by their arrays. */
const PARTIES = [ [ 'chargingStationOperators', 'ChargingStationOperator' ], [ 'eMobilityProviders', 'EMobilityProvider' ],
                  [ 'gridOperators', 'GridOperator' ], [ 'parkingOperators', 'ParkingOperator' ],
                  [ 'chargingStationManufacturers', 'ChargingStationManufacturer' ], [ 'energyMeterManufacturers', 'EnergyMeterManufacturer' ],
                  [ 'transparencySoftwareManufacturers', 'TransparencySoftwareManufacturer' ], [ 'conformityAssessmentBodies', 'ConformityAssessmentBody' ] ];

function partiesOf(content) {
    return [
        ...(content.operator === undefined ? [] : [ { type: 'RoamingNetworkOperator', json: content.operator } ]),
        ...PARTIES.flatMap(([ property, type ]) => (content[property] ?? []).map(json => ({ type, json }))),
    ];
}

const labelOf = ({ type, json }) => type === 'RoamingNetworkOperator' ? `the roaming network operator '${json['@id']}'` : `the ${type} '${json['@id']}'`;

/**
 * RevokedKeyOf of WWCP_POI3: the conflict of a change set of one branch (not of a merge) signed by a key a best common
 * ancestor names for a party, which the other version, still having that party, no longer names for it, or names as not
 * valid at the later of its createdAt and the lastChange of the other version. The signing keys of the roaming network
 * operator are those of its certificates, which are not calculated here.
 */
function revokedKeyOf(commit, other, otherName, bases) {

    const changeSet = commit.changeSet;
    if (changeSet === undefined || (commit.parentIds ?? []).length !== 1)
        return undefined;

    const at = changeSet.createdAt > other.lastChange ? changeSet.createdAt : other.lastChange;

    for (const signature of changeSet.signatures ?? [])
        for (const base of bases) {
            if (base.operator?.signingKeyCertificates !== undefined && canonical(base.operator.signingKeyCertificates).includes(signature.keyId))
                fail(`merge control: the change set '${changeSet['@id']}' is signed by a certified key of the roaming network operator; not calculated here`);
            for (const party of partiesOf(base))
                for (const kind of [ 'signingKeys', 'identityKeys' ]) {
                    if (!(party.json[kind] ?? []).some(key => key['@id'] === signature.keyId))
                        continue;
                    const otherParty = partiesOf(other).find(candidate => candidate.type === party.type && candidate.json['@id'] === party.json['@id']);
                    if (otherParty === undefined)
                        continue;
                    const otherKey = (otherParty.json[kind] ?? []).find(key => key['@id'] === signature.keyId);
                    if (otherKey === undefined)
                        return `The change set '${changeSet['@id']}' is signed by the key '${signature.keyId}' of ${labelOf(party)}, which the ${otherName} no longer names!`;
                    if ((otherKey.notBefore !== undefined && at < otherKey.notBefore) || (otherKey.notAfter !== undefined && at > otherKey.notAfter))
                        return `The change set '${changeSet['@id']}' is signed by the key '${signature.keyId}' of ${labelOf(party)}, which is not valid in the ${otherName} at ${at}!`;
                }
        }

    return undefined;

}

const same    = (a, b) => a === undefined ? b === undefined : b !== undefined && canonical(a) === canonical(b);
const keyOf   = (type, id) => `${type}\u0000${id}`;
const isObj   = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
const idOf    = (element) => typeof element === 'string' ? element : isObj(element) && typeof element['@id'] === 'string' ? element['@id'] : undefined;
const union   = (...lists) => [ ...new Set(lists.flat()) ];
const namesOf = (object) => object === undefined ? [] : Object.keys(object);

/** The fold of an identification under which another spelling of it could name the same: refused, not compared here. */
const folded  = (id) => id.toUpperCase().replace(/^([A-Z]{2})-/, '$1*');

/** The entities of a version, parents before their children: own properties without children, @id, lastChange and eTags. */
export function flatten(content) {

    const entities = new Map();

    const walk = (type, id, parent, json) => {
        const children = MERGE_CHILDREN[type] ?? [];
        const own      = without(json, '@id', 'lastChange', 'eTags', ...children.map(([ property ]) => property));
        const key      = keyOf(type, id);
        entities.set(key, { key, type, id, parent, own, full: json });
        for (const [ property, childType ] of children)
            for (const child of isObj(json[property]) ? [ json[property] ] : Array.isArray(json[property]) ? json[property].filter(isObj) : [])
                walk(childType, child['@id'], key, child);
    };

    walk('RoamingNetwork', content['@id'], undefined, content);
    return entities;

}

/** As an array of identified elements, an absent value as an empty one; undefined when it is none. */
function identified(value) {
    if (value === undefined)
        return [];
    if (!Array.isArray(value))
        return undefined;
    const ids = value.map(idOf);
    if (ids.some(id => id === undefined) || new Set(ids).size !== ids.length)
        return undefined;
    if (new Set(ids.map(folded)).size !== ids.length)
        fail('merge control: elements whose identifications are compared otherwise than as texts are not calculated here');
    return value;
}

/** POIElements.TryMerge: the changes of the second value against the base merged into the first one, or undefined. */
function mergeElements(base, first, second) {

    const b = identified(base), l = identified(first), r = identified(second);
    if (b === undefined || l === undefined || r === undefined || (base === undefined && first === undefined && second === undefined))
        return { merged: false };

    const merged   = l.map(element => structuredClone(element));
    const rightIds = new Set(r.map(idOf));
    const find     = (array, id) => array.findIndex(element => idOf(element) === id);

    for (const baseElement of b) {
        const id = idOf(baseElement);
        if (rightIds.has(id))
            continue;
        const at = find(merged, id);
        if (at < 0)
            continue;
        if (!same(merged[at], baseElement))
            return { merged: false };
        merged.splice(at, 1);
    }

    for (const rightElement of r) {
        const id          = idOf(rightElement);
        const baseAt      = find(b, id);
        const leftAt      = find(merged, id);
        const baseElement = baseAt < 0 ? undefined : b[baseAt];
        const leftElement = leftAt < 0 ? undefined : merged[leftAt];
        if (same(rightElement, baseElement) || same(rightElement, leftElement))
            continue;
        if (leftElement === undefined) {
            if (baseElement !== undefined)
                return { merged: false };
            // Where the ordinal order of the identifications puts it, when the array is in that order, otherwise at its end.
            const ids     = merged.map(idOf);
            const ordered = ids.every((other, i) => i === 0 || ids[i - 1] < other);
            merged.splice(ordered ? ids.filter(other => other < id).length : merged.length, 0, structuredClone(rightElement));
            continue;
        }
        if (baseElement === undefined)
            return { merged: false };
        if (same(leftElement, baseElement)) {
            merged[leftAt] = structuredClone(rightElement);
            continue;
        }
        if (!isObj(leftElement) || !isObj(rightElement) || !isObj(baseElement))
            return { merged: false };
        for (const name of union(namesOf(leftElement), namesOf(rightElement), namesOf(baseElement))) {
            const bv = baseElement[name], lv = leftElement[name], rv = rightElement[name];
            if (same(lv, rv) || same(rv, bv))
                continue;
            if (!same(lv, bv))
                return { merged: false };
            if (rv === undefined)
                delete leftElement[name];
            else
                leftElement[name] = structuredClone(rv);
        }
    }

    return { merged: true, value: merged.length > 0 ? merged : undefined };

}

/**
 * POIElements.Diff, as PropertyChanges of a merge writes it and TryApplyChanges holds it: element by element where the
 * changes are not more than the elements of the new value (that they lead to it exactly, the applier of the generator
 * checks with the ETags), else the property as a whole. Each with the old value it finds.
 */
function propertyChanges(entityType, entityId, propertyName, oldValue, newValue) {

    const whole = () => [ newValue === undefined
                              ? { kind: 'RemoveProperty', entityType, entityId, propertyName, oldValue }
                              : { kind: 'UpdateProperty', entityType, entityId, propertyName, oldValue: oldValue ?? null, newValue: structuredClone(newValue) } ];

    if (AS_A_WHOLE.includes(propertyName))
        return whole();

    const before = identified(oldValue), after = identified(newValue);
    if (before === undefined || after === undefined)
        return whole();

    const pathOf  = (id) => [ { propertyName, elementId: id } ];
    const changes = [];
    const newIds  = new Set(after.map(idOf));

    for (const element of before)
        if (!newIds.has(idOf(element)))
            changes.push({ kind: 'RemoveElement', entityType, entityId, elementPath: pathOf(idOf(element)), oldValue: structuredClone(element) });

    for (const element of after) {
        const old = before.find(candidate => idOf(candidate) === idOf(element));
        if (old === undefined)
            changes.push({ kind: 'AddElement', entityType, entityId, elementPath: pathOf(idOf(element)), newValue: structuredClone(element) });
        else if (!same(old, element)) {
            if (!isObj(old) || !isObj(element))
                changes.push({ kind: 'ReplaceElement', entityType, entityId, elementPath: pathOf(idOf(element)), oldValue: structuredClone(old), newValue: structuredClone(element) });
            else
                for (const name of union(namesOf(old), namesOf(element)).filter(name => !same(old[name], element[name])))
                    changes.push(element[name] !== undefined
                                     ? { kind: 'UpdateElementProperty', entityType, entityId, elementPath: pathOf(idOf(element)), propertyName: name, oldValue: old[name] ?? null, newValue: structuredClone(element[name]) }
                                     : { kind: 'RemoveElementProperty', entityType, entityId, elementPath: pathOf(idOf(element)), propertyName: name, oldValue: old[name] });
        }
    }

    return changes.length > after.length ? whole() : changes;

}

/** The commits a commit is or follows, by the commits of the history by their @id. */
function ancestorsOf(commits, id) {
    const seen = new Set();
    const todo = [ id ];
    while (todo.length > 0) {
        const next = todo.pop();
        if (seen.has(next))
            continue;
        seen.add(next);
        todo.push(...((commits.get(next) ?? fail(`merge control: no commit ${next}`)).commit.parentIds ?? []));
    }
    return seen;
}

/** The best common ancestors of two commits, the common ones no other common one follows, in the order of tips. */
export function bestCommonAncestorsOf(versions, first, second) {
    const others = ancestorsOf(versions, second);
    const common = [ ...ancestorsOf(versions, first) ].filter(id => others.has(id));
    return common.filter(id => !common.some(other => other !== id && ancestorsOf(versions, other).has(id))).
                  sort((a, b) => versions.get(b).commit.revision - versions.get(a).commit.revision || (a < b ? -1 : 1));
}

const CONFLICT = '@conflict';

/** The conflict marker of a virtual merge base, absent values left out: it equals no value of a version. */
const conflictMarker = (base, left, right) => ({ [CONFLICT]: { ...(base  === undefined ? {} : { base }), ...(left  === undefined ? {} : { left }), ...(right === undefined ? {} : { right }) } });
const isConflicted   = (entity) => entity?.own[CONFLICT] !== undefined;

/** MergeVirtual of WWCP_POI3: the entities of two common ancestors merged, a conflict marker where they conflict (5.3). */
function virtualBaseOf(B, L, R) {

    const unchanged  = (entity, base) => entity.parent === base.parent && same(entity.own, base.own);
    const conflicted = (entity, b, l, r) => ({ ...entity, own: conflictMarker(b?.own, l?.own, r?.own) });
    const entities   = new Map();

    for (const key of union([ ...L.keys() ], [ ...R.keys() ])) {

        const b = B.get(key), l = L.get(key), r = R.get(key);

        if (l === undefined || r === undefined) {
            const one = l ?? r;
            if (b === undefined)
                entities.set(key, one);
            else if (!unchanged(one, b))
                entities.set(key, conflicted(one, b, l, r));
        }
        else if (l.parent !== r.parent)
            entities.set(key, b !== undefined && unchanged(l, b) ? r : b !== undefined && unchanged(r, b) ? l : conflicted(l, b, l, r));
        else if (isConflicted(b))
            entities.set(key, same(l.own, r.own) ? l : conflicted(l, b, l, r));
        else {
            const own = {};
            for (const name of union(namesOf(l.own), namesOf(r.own), namesOf(b?.own))) {
                const bv       = b?.own[name], lv = l.own[name], rv = r.own[name];
                const elements = same(lv, rv) || same(rv, bv) ? { merged: true, value: lv }
                               : same(lv, bv)                 ? { merged: true, value: rv }
                               : b !== undefined && !AS_A_WHOLE.includes(name) ? mergeElements(bv, lv, rv)
                               : { merged: false };
                const value    = elements.merged ? elements.value : conflictMarker(bv, lv, rv);
                if (value !== undefined)
                    own[name] = structuredClone(value);
            }
            entities.set(key, { ...l, own });
        }

    }

    return entities;

}

/** The entities of the merge base of two commits: of their best common ancestor, or of several merged one after the other. */
function mergeBaseOf(versions, first, second) {
    const [ best, ...others ] = bestCommonAncestorsOf(versions, first, second);
    return others.reduce((base, other) => virtualBaseOf(mergeBaseOf(versions, best, other), base, flatten(versions.get(other).content)),
                         flatten(versions.get(best).content));
}

/**
 * The merge of two tips of a history: `versions` its versions ({ commit, content }) by their commit @id, `first` and
 * `second` the @ids of the tips in their order (the higher revision first, then the lower @id). The changes leading from
 * the version of the first one to the merge, or the conflicts, in the words of WWCP_POI3. `reversed`, of the tips in the
 * other order: what a merge commit naming its parents in the wrong order would have to change; without `revokedKeys`,
 * the three-way merge a merge commit would have where it passes over the conflicts of keys.
 */
export function mergeControl(versions, first, second, { reversed = false, revokedKeys = true } = {}) {

    const left  = versions.get(first)  ?? fail(`merge control: no version of ${first}`);
    const right = versions.get(second) ?? fail(`merge control: no version of ${second}`);
    const order = left.commit.revision > right.commit.revision || (left.commit.revision === right.commit.revision && first < second);
    if (order === reversed)
        fail(`merge control: ${first} and ${second} are not in the order of tips`);

    const leftAncestors  = ancestorsOf(versions, first);
    const rightAncestors = ancestorsOf(versions, second);
    const bestIds        = bestCommonAncestorsOf(versions, first, second);
    if (bestIds.length === 0)
        fail(`merge control: ${first} and ${second} have no common ancestor`);

    // The commits of each branch the other one does not have, ordinal by their @id (CommonAncestry of WWCP_POI3).
    const leftOnly  = [ ...leftAncestors  ].filter(id => !rightAncestors.has(id)).sort();
    const rightOnly = [ ...rightAncestors ].filter(id => !leftAncestors.has(id)).sort();

    // The conflicts of preconditions (5.3), not calculated here: no change set of a branch has one.
    for (const id of [ ...leftOnly, ...rightOnly ])
        if (versions.get(id).commit.changeSet?.preconditions !== undefined)
            fail(`merge control: the change set of ${id} has preconditions; their conflicts are not calculated here`);

    // The conflicts of keys (5.3), as BrokenPreconditions and RevokedKeys of WWCP_POI3 come before the three-way merge.
    const bases   = bestIds.map(id => versions.get(id).content);
    const revoked = [
        ...rightOnly.map(id => revokedKeyOf(versions.get(id).commit, left.content,  'left version',  bases)),
        ...leftOnly. map(id => revokedKeyOf(versions.get(id).commit, right.content, 'right version', bases)),
    ].filter(conflict => conflict !== undefined);
    if (revoked.length > 0 && revokedKeys)
        return { bestIds, conflicts: revoked };

    const B = mergeBaseOf(versions, first, second), L = flatten(left.content), R = flatten(right.content);

    const spellings = new Map();
    for (const entities of [ B, L, R ])
        for (const entity of entities.values()) {
            const fold = keyOf(entity.type, folded(entity.id));
            if ((spellings.get(fold) ?? entity.id) !== entity.id)
                fail(`merge control: the ${entity.type} '${entity.id}' is spelled otherwise in another version; identifications are compared as texts here`);
            spellings.set(fold, entity.id);
        }

    const updates   = [];
    const conflicts = [];
    const targets   = new Map();

    const keys = [ ...L.keys(), ...[ ...R.keys() ].filter(key => !L.has(key)), ...[ ...B.keys() ].filter(key => !L.has(key) && !R.has(key)) ];

    for (const key of keys) {

        const b = B.get(key), l = L.get(key), r = R.get(key);

        if (l === undefined && r === undefined)
            continue;
        if (l === undefined || r === undefined)
            fail(`merge control: ${key.replace('\u0000', ' ')} is added or removed by one tip; not calculated here`);
        if (l.parent !== r.parent)
            fail(`merge control: ${key.replace('\u0000', ' ')} is under different parents; not calculated here`);

        // Conflicted in the virtual merge base: as a whole, unless both have it the same.
        if (isConflicted(b)) {
            if (!same(l.own, r.own))
                conflicts.push(`The common ancestors of both versions conflict at the ${l.type} '${l.id}', and the versions have it differently!`);
            continue;
        }

        const target      = structuredClone(l.own);
        let   conflicting = false;

        for (const name of union(namesOf(l.own), namesOf(r.own), namesOf(b?.own))) {

            const bv = b?.own[name], lv = l.own[name], rv = r.own[name];

            if (same(lv, rv) || same(rv, bv))
                continue;

            if (same(lv, bv)) {
                if (rv === undefined)
                    delete target[name];
                else
                    target[name] = structuredClone(rv);
                continue;
            }

            if (b !== undefined && !AS_A_WHOLE.includes(name)) {
                const elements = mergeElements(bv, lv, rv);
                if (elements.merged) {
                    if (elements.value === undefined)
                        delete target[name];
                    else
                        target[name] = elements.value;
                    continue;
                }
            }

            conflicting = true;
            conflicts.push(b === undefined
                               ? `Both versions added the ${l.type} '${l.id}', with different values of '${name}'!`
                               : `Both versions changed '${name}' of the ${l.type} '${l.id}' differently!`);

        }

        if (conflicting || same(target, l.own))
            continue;

        if (l.type === 'ChargingStationModel' || l.type === 'EnergyMeterModel')
            fail(`merge control: the changes of a ${l.type} name its parent; not calculated here`);

        targets.set(key, target);

        for (const name of union(namesOf(target), namesOf(l.own)).filter(name => !same(target[name], l.own[name])))
            updates.push(...propertyChanges(l.type, l.id, name, l.own[name], target[name]));

    }

    return conflicts.length > 0
               ? { bestIds, conflicts }
               : { bestIds, changes: updates, targets };

}
