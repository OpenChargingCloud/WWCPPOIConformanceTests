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

import { fail } from './config.mjs';
import { verifiesWith } from './crypto.mjs';
import { changeSetSignatureInput } from './poi.mjs';


// =====================================================================================================================
//  The control of the ownership of a change set (4.1): whether it is signed by the owners of every change it makes, by
//  keys of the version it is applied to, as TryCheckOwnership of WWCP_POI3 checks it, in its order and its words (but
//  why a signature does not verify)
// =====================================================================================================================
//
// Of the changes of parties alone - the roaming network itself and the parties besides its operator, added and changed
// by their properties: what these vectors make. A change of the operator, the removal of a party, a change of the keys
// of a party, of an element or of what a party embeds, and a party named in another spelling than its version holds it,
// the control refuses rather than guess.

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

// The embedded children a party must not be added with (PartyChildren of WWCP_POI3).
const PARTY_CHILDREN = {
    ChargingStationOperator:           [ 'chargingPools', 'chargingTariffs', 'EVSETemplates', 'chargingStationTemplates', 'chargingPoolTemplates', 'chargingTariffTemplates',
                                         'energyMeterTemplates', 'EVSEGroups', 'chargingStationGroups', 'chargingPoolGroups', 'chargingTariffGroups', 'energyMeterGroups',
                                         'chargingTariffOffers', 'parkingSpaces' ],
    EMobilityProvider:                 [ 'EVSEGroups', 'chargingStationGroups', 'chargingPoolGroups', 'chargingTariffOffers' ],
    GridOperator:                      [ 'gridConnectionPoints', 'energyMeterTemplates', 'energyMeterGroups' ],
    ParkingOperator:                   [ 'parkingGarages', 'parkingSpaces', 'parkingSensors', 'parkingSpaceTemplates', 'parkingSpaceGroups', 'parkingProducts' ],
    ChargingStationManufacturer:       [ 'chargingStationModels' ],
    EnergyMeterManufacturer:           [ 'energyMeterModels' ],
    TransparencySoftwareManufacturer:  [ 'transparencySoftware' ],
    ConformityAssessmentBody:          [ 'certificates' ],
};

const time    = (text) => Date.parse(text);
const validAt = (key, t) => (key.notBefore === undefined || time(key.notBefore) <= t) && (key.notAfter === undefined || t <= time(key.notAfter));
const holder  = (key) => key.holder ?? '';
const isKeyProperty = (name) => name === 'signingKeys' || name === 'identityKeys';

/**
 * Why the given change set, applied to the given version (the JSON of a roaming network), is not signed by the owners of
 * every change it makes; undefined where it is. As TryCheckOwnership of WWCP_POI3, the keys valid at its createdAt.
 */
export function ownershipErrorOf(version, changeSet) {

    const operator   = version.operator ?? fail('control: a version without a roaming network operator, whose ownership the control does not calculate');
    const rno        = `the roaming network operator '${operator['@id']}'`;
    const parties    = new Map([ [ rno, { signingKeys: (operator.signingKeyCertificates ?? []).map(certificate => certificate.signingKey), identityKeys: operator.identityKeys ?? [], minConsensus: operator.minConsensus ?? 1 } ] ]);
    for (const [ entityType, array ] of Object.entries(PARTY_ARRAYS))
        for (const party of version[array] ?? [])
            parties.set(`the ${entityType} '${party['@id']}'`, { signingKeys: party.signingKeys ?? [], identityKeys: party.identityKeys ?? [], minConsensus: party.minConsensus ?? 1 });

    const signatures = changeSet.signatures ?? [];
    const changes    = changeSet.changes ?? [];

    if (signatures.length === 0)
        return 'The change set is unsigned: every change set must be signed by the owners of what it changes!';

    for (const change of changes) {
        if (change.entityType === 'RoamingNetworkOperator')
            fail('control: a change of the roaming network operator, whose ownership the control does not calculate');
        if (change.entityType !== 'RoamingNetwork' && PARTY_ARRAYS[change.entityType] === undefined)
            fail(`control: a change of a ${change.entityType}, whose ownership the control does not calculate`);
        if (![ 'Add', 'UpdateProperty', 'RemoveProperty' ].includes(change.kind) || change.elementPath !== undefined)
            fail(`control: a change ${change.kind} of a ${change.entityType}, whose ownership the control does not calculate`);
        if (isKeyProperty(change.propertyName) || change.propertyName === 'minConsensus')
            fail(`control: a change of the ${change.propertyName} of a party, whose ownership the control does not calculate`);
        if (change.entityType !== 'RoamingNetwork' && change.kind !== 'Add' && !parties.has(`the ${change.entityType} '${change.entityId}'`))
            fail(`control: a change of the ${change.entityType} '${change.entityId}', which the version does not hold in this spelling`);
    }

    // TryGetSigners: the parties and kinds of keys that signed it, and the new identity keys proving their possession.
    const createdAt  = time(changeSet.createdAt);
    const signedBy   = new Map();
    const possessed  = new Set();
    const newKeys    = changes.flatMap(change => change.kind === 'Add' && PARTY_ARRAYS[change.entityType] !== undefined
                                                     ? (change.newValue?.identityKeys ?? []).map(key => ({ partyId: `the ${change.entityType} '${change.entityId}'`, key }))
                                                     : []);

    for (const [ index, signature ] of signatures.entries()) {

        let keyFound = false;

        for (const [ partyId, party ] of parties)
            for (const [ kind, keys ] of [ [ 'signing', party.signingKeys ], [ 'identity', party.identityKeys ] ]) {

                const key = keys.find(candidate => candidate['@id'] === signature.keyId);
                if (key === undefined)
                    continue;

                keyFound = true;

                if (!validAt(key, createdAt))
                    return `Signature ${index}: the key '${key['@id']}' of ${partyId} is not valid at ${changeSet.createdAt}!`;

                if (verifiesWith(signature.algorithm, key.key, changeSetSignatureInput(changeSet, signature), signature.value) !== true)
                    return `Signature ${index} by the key '${key['@id']}' of ${partyId} is invalid`;

                const of = `${partyId}|${kind}`;
                signedBy.set(of, [ ...(signedBy.get(of) ?? []), key ]);

            }

        for (const { partyId, key } of newKeys.filter(newKey => newKey.key['@id'] === signature.keyId)) {
            keyFound = true;
            if (verifiesWith(signature.algorithm, key.key, changeSetSignatureInput(changeSet, signature), signature.value) !== true)
                return `Signature ${index} by the new identity key '${key['@id']}' of ${partyId} is invalid`;
            possessed.add(key['@id']);
        }

        if (!keyFound)
            return `Signature ${index}: the key '${signature.keyId}' is no key of a party of the roaming network '${version['@id']}'!`;

    }

    // TryCheckOwners, stopping at the first change missing signatures of its owners.
    for (const [ index, change ] of changes.entries()) {

        const partyId = `the ${change.entityType} '${change.entityId}'`;
        const party   = parties.get(partyId);

        // The usages of what it changes (POIKeyUsages.Of): of a party "party", but the EV Taler merchant and the web payment
        // page of a charging station operator, "payments"; of the operator also "party" alone (UsagesOf).
        const usages  = change.entityType === 'ChargingStationOperator' && [ 'evTaler', 'webPaymentURL' ].includes(change.propertyName) ? [ 'payments' ] : [ 'party' ];
        const usagesOf = (owner) => owner === rno && !(usages.length === 1 && usages[0] === 'party') ? [ usages, [ 'party' ] ] : [ usages ];
        const maySign  = (key, owner) => usagesOf(owner).some(set => set.every(usage => (key.usages ?? []).length === 0 || key.usages.includes(usage)));

        // TryGetOwners: the roaming network by its operator; a party added by the operator, changed by itself - by the
        // operator where it has no signing keys (SignerOf); the notified body number and legislations of a body by the operator.
        const owners  = change.entityType === 'RoamingNetwork' || change.kind === 'Add' ||
                        (change.entityType === 'ConformityAssessmentBody' && [ 'notifiedBodyNumber', 'notifiedFor' ].includes(change.propertyName))
                            ? [ [ rno, 'signing' ] ]
                            : party !== undefined && party.signingKeys.length === 0
                                  ? [ [ rno, 'signing' ] ]
                                  : [ [ partyId, 'signing' ] ];

        const minConsensusOf = (owner) => parties.get(owner)?.minConsensus ?? 1;

        const holdersOf = (owner) => new Set(owners.filter(([ id ]) => id === owner)
                                                   .flatMap(([ id, kind ]) => (signedBy.get(`${id}|${kind}`) ?? []).filter(key => kind === 'identity' || maySign(key, id)).map(holder))).size;

        if (!owners.some(([ owner ]) => holdersOf(owner) >= minConsensusOf(owner))) {
            const quorums    = owners.some(([ owner ]) => minConsensusOf(owner) > 1);
            const usageNamed = owners.some(([ owner, kind ]) => kind === 'signing' && (signedBy.get(`${owner}|${kind}`) ?? []).some(key => !maySign(key, owner)));
            const property   = change.propertyName !== undefined ? ` ('${change.propertyName}')` : '';
            return `Change ${index}: ${change.kind} of the ${change.entityType} '${change.entityId}'${property} needs ${quorums ? 'signatures' : 'a signature'} by ` +
                   owners.map(([ owner, kind ]) => (minConsensusOf(owner) > 1
                                                        ? `${kind} keys of ${minConsensusOf(owner)} holders of ${owner}`
                                                        : `a${kind === 'identity' ? 'n identity' : ' signing'} key of ${owner}`) +
                                                   (kind === 'signing' && usageNamed
                                                        ? ` that may sign ${usagesOf(owner).map(set => set.map(usage => `'${usage}'`).join(' and ')).join(' or ')}`
                                                        : '')).join(' or ') + '!';
        }

        // TryCheckPartyChange: a party is added with its keys, unless a grid operator or a body not taking part, and
        // without what it embeds.
        if (change.kind === 'Add' && PARTY_ARRAYS[change.entityType] !== undefined && typeof change.newValue === 'object' && change.newValue !== null) {
            const withoutKeys = [ 'GridOperator', 'ConformityAssessmentBody' ].includes(change.entityType) &&
                                change.newValue.signingKeys === undefined && change.newValue.identityKeys === undefined;
            if (!withoutKeys)
                for (const keysProperty of [ 'signingKeys', 'identityKeys' ])
                    if (!Array.isArray(change.newValue[keysProperty]) || change.newValue[keysProperty].length === 0)
                        return `Change ${index}: the ${change.entityType} '${change.entityId}' must be added with its ${keysProperty}!`;
            const child = PARTY_CHILDREN[change.entityType].find(name => Array.isArray(change.newValue[name]) && change.newValue[name].length > 0);
            if (child !== undefined)
                return `Change ${index}: the ${change.entityType} '${change.entityId}' must be added without its ${child}: they are its own to add!`;
        }

        // Every identity key it enters signs it as well: the proof that its party holds it.
        for (const { key } of newKeys.filter(newKey => newKey.partyId === partyId && change.kind === 'Add' && !possessed.has(newKey.key['@id'])))
            return `Change ${index}: ${change.kind} of the ${change.entityType} '${change.entityId}' needs a signature by the new identity key '${key['@id']}' of ${partyId}, as the proof that it holds it!`;

    }

    return undefined;

}
