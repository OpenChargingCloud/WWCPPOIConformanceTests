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

import { CSHARP, SPEC, TYPESCRIPT, deviation } from '../lib/config.mjs';
import { copyOf } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';

/**
 * What an offer proof of an EVSE (14.7) is refused for, one change of a network each, attested anew by the quorum of its
 * operator, so that nothing else is wrong of it, and what is taken at the edges. `operatorOnly` and `withProvider` are
 * networks and the proofs of them taken, `buildProof(network, plan, label)` prunes and attests one, `offersPlan` is what
 * is given of DE*GEF, `offer` makes an offer of a discount, and `accept` and `refuse` keep a vector.
 */
export function offerRefusals({ operatorOnly, withProvider, buildProof, offersPlan, offer, meta, accept, refuse }) {

    quoted(SPEC, 'carry a valid identification in strictly ascending ordinal `@id` order within its array, with group prefixes', 'that every party and group given is checked, 14.7');
    quoted(SPEC, 'matching their owner (and operator group members belonging to that operator).', 'the owners of groups, 14.7');
    quoted(SPEC, 'offer in it MUST parse as a provider offer (naming neither `sessions` nor `eMobilityProviderIds`), and for', 'what an offer of a provider must not name, 14.7');
    quoted(SPEC, 'out), and applies at `at` when `notBefore` ≤ `at` ≤ `notAfter` and `IsOpenAt(at, timeZone)` holds. All', 'when an offer applies, 14.7');

    const PROVIDER = { eMobilityProviderId: 'DE-GDF' };

    /** The network changed; `change` gets it, DE*GEF, and DE-GDF of it. */
    const changed = (network, change = () => {}) => {
        const copy = copyOf(network);
        change(copy, copy.chargingStationOperators[0], copy.eMobilityProviders?.[1]);
        return copy;
    };
    const evseOf    = (gef) => gef.chargingPools[0].chargingStations[0].EVSEs[0];
    const poolOf    = (gef) => gef.chargingPools[0];
    const group     = (id, members) => ({ '@id': id, name: { en: id }, ...members, ...meta });
    const discount  = (id, more)    => offer(id, 10, more);

    const operators = (plan = {}, others = {}) => ({ chargingStationOperators: { ids: [ 'DE*GEF', ...Object.keys(others) ], children: { 'DE*GEF': offersPlan(plan), ...others } } });
    const provider  = (plan = {}, others = {}) => ({ eMobilityProviders: { ids: [ 'DE-GDF', ...Object.keys(others) ], children: { 'DE-GDF': { chargingPoolGroups: { ids: [ 'DE*GDF*PG_FAV' ] }, chargingTariffOffers: 'complete', ...plan }, ...others } } });
    const both      = { ...operators({ chargingStationGroups: { ids: [ 'DE*GEF*SG_OTHER' ] } }), ...provider() };
    const poolPlan  = (poolId, stations) => ({ chargingPools: { ids: [ poolId ], children: { [poolId]: { chargingStations: { ids: Object.keys(stations), children: stations } } } } });
    const S1        = { 'DE*GEF*S1': { EVSEs: 'complete' } };

    const labelled = (id, network, change, plan) => buildProof(changed(network, change), plan, id);

    /** `reason` as both word it, or [ WWCP_POI3, WWCP_POI.TS ]. */
    const reasonOf = (reason) => Array.isArray(reason) ? { reasons: { [CSHARP]: reason[0], [TYPESCRIPT]: reason[1] } } : { reason };
    const markerOf = (name)   => name === undefined ? {} : deviation(name);

    /** Of the operator alone, refused. */
    const ofOperator = (id, description, change, reason, { plan = operators(), name, query = {}, control = operatorOnly.control } = {}) =>
        refuse(`refused-${id}`, description, labelled(id, operatorOnly.network, change, plan), control, { ...reasonOf(reason), ...markerOf(name) }, query);

    /** With DE-GDF asked for, refused. */
    const ofProvider = (id, description, change, reason, { plan = both, name, query = PROVIDER, control = withProvider.control } = {}) =>
        refuse(`refused-${id}`, description, labelled(id, withProvider.network, change, plan), control, { ...reasonOf(reason), ...markerOf(name) }, query);

    const resultOf = (more = {}) => ({
        timeZone:                   'Europe/Berlin',
        regularTariffIds:           [ 'DE*GEF*T1' ],
        providerPresent:            false,
        operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
        operatorApplicableOfferIds: [ 'gef-evening' ],
        providerCoveringOfferIds:   [],
        applicableOfferIds:         [ 'gef-evening' ],
        ...more,
    });

    const taken = (id, description, network, change, plan, result, query = {}) =>
        accept(id, description, labelled(id, network, change, plan), { ...query, result });


    // ---- What is asked for: the control asks the same proof for DE*GEF*E1*1

    for (const [ id, description, query, reason ] of [
        [ 'evse-id-invalid',     'an EVSE identification that is none',                { evseId: 'DE*GEF*X1*1' },          "Invalid EVSE identification 'DE*GEF*X1*1'!" ],
        [ 'evse-id-empty',       'an empty EVSE identification',                       { evseId: '' },                     "Invalid EVSE identification ''!" ],
        [ 'evse-id-lower-case',  'an EVSE identification in lower case',              { evseId: 'de*gef*e1*1' },          "Invalid EVSE identification 'de*gef*e1*1'!" ],
        [ 'provider-id-invalid', 'an e-mobility provider identification that is none', { eMobilityProviderId: 'DE-GD' },   "Invalid e-mobility provider identification 'DE-GD'!" ],
        [ 'provider-id-empty',   'an empty e-mobility provider identification',        { eMobilityProviderId: '' },        "Invalid e-mobility provider identification ''!" ],
    ])
        refuse(`refused-${id}`, `Refuses ${description}.`, operatorOnly.control, operatorOnly.control, { reason, controlQuery: { evseId: 'DE*GEF*E1*1' } }, query);


    // ---- The operators and providers given

    const ORDER = (what) => `The ${what}s in the proof must be in strictly ascending ordinal order of their identifications!`;
    const TWICE = (what, id) => `The ${what} '${id}' must not be given twice in the proof!`;
    const other = (id) => ({ '@id': id, name: { en: id }, ...meta });

    for (const [ id, description, written ] of [
        [ 'operator-invalid',   'whose identification is none', 'DE*I' ],
        [ 'operator-untrimmed', 'whose identification has a space after it', 'DE*ION ' ],
    ])
        ofOperator(id, `Refuses a proof giving a charging station operator ${description}.`, one => { one.chargingStationOperators[1]['@id'] = written; },
                   `Invalid charging station operator identification '${written}' in the proof!`, { plan: operators({}, { [written]: {} }) });
    ofOperator('operator-without-id', 'Refuses a proof giving a charging station operator without an @id.', one => { delete one.chargingStationOperators[1]['@id']; },
               "Invalid charging station operator identification '' in the proof!", { plan: { chargingStationOperators: { all: { 'DE*GEF': offersPlan() } } } });
    ofOperator('operators-out-of-order', 'Refuses operators in another order than that of their identifications, DE*ION before DE*GEF.', one => { one.chargingStationOperators.reverse(); },
               ORDER('charging station operator'), { plan: operators({}, { 'DE*ION': {} }) });
    ofOperator('operator-twice', 'Refuses the operator given twice.', (one, gef) => { one.chargingStationOperators.splice(1, 0, copyOf(gef)); },
               ORDER('charging station operator'), { plan: { chargingStationOperators: { all: { 'DE*GEF': offersPlan() } } } });
    ofOperator('operator-lower-case', 'Refuses the operator given once more as DE*gef: it is written in upper case.', one => { one.chargingStationOperators.splice(1, 0, other('DE*gef')); },
               "Invalid charging station operator identification 'DE*gef' in the proof!", { plan: operators({}, { 'DE*gef': {} }) });

    for (const [ id, description, written ] of [
        [ 'provider-invalid',   'whose identification is none', 'DE-GD' ],
        [ 'provider-untrimmed', 'whose identification has a space after it', 'DE-ABC ' ],
    ])
        ofProvider(id, `Refuses a proof giving an e-mobility provider ${description}, though it is not the one asked for.`, one => { one.eMobilityProviders[0]['@id'] = written; },
                   `Invalid e-mobility provider identification '${written}' in the proof!`, { plan: { ...both, ...provider({}, { [written]: {} }) } });
    ofProvider('providers-out-of-order', 'Refuses providers in another order than that of their identifications, DE-GDF before DE-ABC.', one => { one.eMobilityProviders.splice(0, 2, one.eMobilityProviders[1], one.eMobilityProviders[0]); },
               ORDER('e-mobility provider'), { plan: { ...both, ...provider({}, { 'DE-ABC': {} }) } });
    ofProvider('provider-twice-otherwise-written', 'Refuses a provider given twice, as DE*GDF and as DE-GDF: which offers are its own would be open.', one => { one.eMobilityProviders.unshift(other('DE*GDF')); },
               TWICE('e-mobility provider', 'DE-GDF'), { plan: { ...both, ...provider({}, { 'DE*GDF': {} }) } });
    ofProvider('provider-twice-not-asked-for', 'Refuses a provider given twice, DE*GDF and DE-GDF, though no provider is asked for.', one => { one.eMobilityProviders.unshift(other('DE*GDF')); },
               TWICE('e-mobility provider', 'DE-GDF'), { plan: { ...both, ...provider({}, { 'DE*GDF': {} }) }, query: {} });


    // ---- The charging station of the EVSE

    const NO_STATION = "The proof gives no charging station of the EVSE 'DE*GEF*E1*1' completely!";

    ofOperator('station-pruned', 'Refuses a proof whose charging pools are pruned: no station of the EVSE is given.', undefined, NO_STATION, { plan: operators({ chargingPools: 'pruned' }) });
    ofOperator('evses-pruned',   'Refuses a proof giving the station with its EVSEs pruned.', undefined, NO_STATION, { plan: operators(poolPlan('DE*GEF*P1', { 'DE*GEF*S1': {} })) });
    ofOperator('evses-partial',  'Refuses a proof giving the EVSE as a leaf of its station: the station is not given completely.', undefined, NO_STATION,
               { plan: operators(poolPlan('DE*GEF*P1', { 'DE*GEF*S1': { EVSEs: { ids: [ 'DE*GEF*E1*1' ] } } })) });
    ofOperator('evse-of-another-station', 'Refuses a proof giving another station than that of the EVSE.', undefined, NO_STATION, { plan: operators(poolPlan('DE*GEF*P1', { 'DE*GEF*S2': { EVSEs: 'complete' } })) });
    ofOperator('evse-of-another-operator', 'Refuses the EVSE given at a station of another operator, DE*ION.', (one, gef) => {
                   const ion = one.chargingStationOperators[1];
                   ion.chargingPools[0].chargingStations[0].EVSEs = [ copyOf(evseOf(gef)) ];
               }, NO_STATION,
               { plan: operators({ chargingPools: 'pruned' }, { 'DE*ION': poolPlan('DE*ION*P1', { 'DE*ION*S1': { EVSEs: 'complete' } }) }) });
    ofOperator('evse-at-two-stations', 'Refuses the EVSE given at two stations.', (one, gef) => { poolOf(gef).chargingStations[1].EVSEs = [ copyOf(evseOf(gef)) ]; },
               "The proof gives more than one charging station of the EVSE 'DE*GEF*E1*1'!", { plan: operators(poolPlan('DE*GEF*P1', { ...S1, 'DE*GEF*S2': { EVSEs: 'complete' } })) });
    ofOperator('evse-twice', 'Refuses the EVSE given twice at its station.', (one, gef) => { poolOf(gef).chargingStations[0].EVSEs.push(copyOf(evseOf(gef))); },
               "The proof gives more than one charging station of the EVSE 'DE*GEF*E1*1'!");

    for (const [ id, description, written ] of [ [ 'invalid', 'that is none', 'DE*GEF*X1' ], [ 'of-another-operator', 'of another operator', 'DE*ION*P1' ] ])
        ofOperator(`pool-id-${id}`, `Refuses the charging pool of the EVSE with an identification ${description}.`, (one, gef) => { poolOf(gef)['@id'] = written; },
                   `Invalid charging pool '${written}' in the proof!`, { plan: operators(poolPlan(written, S1)) });
    for (const [ id, description, written ] of [ [ 'invalid', 'that is none', 'DE*GEF*X1' ], [ 'of-another-operator', 'of another operator', 'DE*ION*S1' ] ])
        ofOperator(`station-id-${id}`, `Refuses the charging station of the EVSE with an identification ${description}.`, (one, gef) => { poolOf(gef).chargingStations[0]['@id'] = written; },
                   `Invalid charging station '${written}' in the proof!`, { plan: operators(poolPlan('DE*GEF*P1', { [written]: { EVSEs: 'complete' } })) });


    // ---- The time zone of the charging pool

    const NO_ZONE = "of the charging pool 'DE*GEF*P1' is no time zone of a region of the IANA time zone database this reader knows!";

    for (const [ id, description, value ] of [
        [ 'offset',  'an offset, +02:00',          '+02:00' ],
        [ 'windows', 'the name Windows gives it, W. Europe Standard Time', 'W. Europe Standard Time' ],
        [ 'empty',   'an empty text',              '' ],
        [ 'space',   'a space',                    ' ' ],
        [ 'number',  'a number',                   1 ],
        [ 'null',    'null',                       null ],
    ])
        ofOperator(`time-zone-${id}`, `Refuses ${description} as the time zone of the charging pool, rather than to fall back to UTC.`, (one, gef) => { poolOf(gef).timeZone = value; }, NO_ZONE);


    // ---- The charging tariffs of the EVSE

    for (const [ id, description, value ] of [
        [ 'text',   'a text',               'DE*GEF*T1' ],
        [ 'number', 'an array of a number', [ 1 ] ],
        [ 'null',   'null',                 null ],
    ])
        ofOperator(`tariff-ids-${id}`, `Refuses ${description} as the chargingTariffIds of the EVSE.`, (one, gef) => { evseOf(gef).chargingTariffIds = value; },
                   "Invalid chargingTariffIds of the EVSE 'DE*GEF*E1*1' in the proof!");
    ofOperator('tariff-id-invalid', 'Refuses an EVSE naming a charging tariff identification that is none.', (one, gef) => { evseOf(gef).chargingTariffIds = [ 'DE*GEF*X1' ]; },
               "Invalid charging tariff identification 'DE*GEF*X1' of the EVSE 'DE*GEF*E1*1' in the proof!");
    ofOperator('tariff-another-given', 'Refuses a proof giving another charging tariff than that of the EVSE.', undefined, "The charging tariff 'DE*GEF*T1' of the EVSE 'DE*GEF*E1*1' is not given by the proof!",
               { plan: operators({ chargingTariffs: { ids: [ 'DE*GEF*T2' ] } }) });

    const TARIFF = "The charging tariff 'DE*GEF*T1' of the EVSE 'DE*GEF*E1*1' in the proof is invalid: ";

    ofOperator('tariff-without-currency', 'Refuses a charging tariff of the EVSE without a currency.', (one, gef) => { delete gef.chargingTariffs[0].currency; }, `${TARIFF}an effective charging tariff must have a currency and elements!`);
    ofOperator('tariff-without-elements', 'Refuses a charging tariff of the EVSE without elements.',   (one, gef) => { delete gef.chargingTariffs[0].elements; }, `${TARIFF}an effective charging tariff must have a currency and elements!`);
    ofOperator('tariff-currency-unknown', 'Refuses a charging tariff of the EVSE whose currency is none.', (one, gef) => { gef.chargingTariffs[0].currency = 'EURO'; }, TARIFF);
    taken('tariff-id-in-another-case', 'Takes a charging tariff the EVSE names in another case, DE*GEF*Tac for DE*GEF*TAC.', operatorOnly.network,
          (one, gef) => { gef.chargingTariffs.reverse()[1]['@id'] = 'DE*GEF*TAC'; evseOf(gef).chargingTariffIds = [ 'DE*GEF*Tac' ]; },
          operators({ chargingTariffs: { ids: [ 'DE*GEF*TAC' ] } }), resultOf({ regularTariffIds: [ 'DE*GEF*TAC' ] }));


    // ---- The groups given

    const KINDS = [
        { id: 'evse-group',    what: 'EVSE group',             array: 'EVSEGroups',            members: 'EVSEIds',            tag: 'EG', own: 'DE*GEF*E1*1', foreign: 'DE*ION*E1*1', bad: 'DE*GEF*X1*1' },
        { id: 'station-group', what: 'charging station group', array: 'chargingStationGroups', members: 'chargingStationIds', tag: 'SG', own: 'DE*GEF*S1',   foreign: 'DE*ION*S1',   bad: 'DE*GEF*X1' },
        { id: 'pool-group',    what: 'charging pool group',    array: 'chargingPoolGroups',    members: 'chargingPoolIds',    tag: 'PG', own: 'DE*GEF*P1',   foreign: 'DE*ION*P1',   bad: 'DE*GEF*X1' },
    ];

    for (const { id, what, array, members, tag, own, foreign, bad } of KINDS) {

        /** DE*GEF with further groups of this kind, all of this kind given. */
        const groups = (name, description, added, reason, sorted = true) =>
            ofOperator(`${id}-${name}`, description, (one, gef) => {
                gef[array].push(...added);
                if (sorted)
                    gef[array].sort((a, b) => a['@id'] < b['@id'] ? -1 : a['@id'] > b['@id'] ? 1 : 0);
            }, reason, { plan: operators({ [array]: 'complete' }) });

        groups('member-invalid',     `Refuses a ${what} naming a member that is none.`,                 [ group(`DE*GEF*${tag}9`,  { [members]: [ bad ] }) ],     `Invalid ${what} 'DE*GEF*${tag}9' in the proof: `);
        groups('id-invalid',         `Refuses a ${what} whose identification is none.`,                 [ group('DE*GEF*X9',       { [members]: [ own ] }) ],     `Invalid ${what} 'DE*GEF*X9' in the proof: `);
        groups('id-untrimmed',       `Refuses a ${what} whose identification has a space after it.`,    [ group(`DE*GEF*${tag}9 `, { [members]: [ own ] }) ],     `Invalid ${what} 'DE*GEF*${tag}9 ' in the proof!`);
        groups('out-of-order',       `Refuses a ${what} after one its identification comes before.`,    [ group(`DE*GEF*${tag}9`,  { [members]: [ own ] }), group(`DE*GEF*${tag}8`, { [members]: [ own ] }) ], ORDER(what), false);
        groups('twice',              `Refuses a ${what} given twice, ${tag}X and ${tag}x.`,             [ group(`DE*GEF*${tag}X`,  { [members]: [ own ] }), group(`DE*GEF*${tag}x`, { [members]: [ own ] }) ], TWICE(what, `DE*GEF*${tag}x`));
        groups('of-another-operator', `Refuses a ${what} of another operator among those of DE*GEF.`,   [ group(`DE*ION*${tag}9`,  { [members]: [ own ] }) ],     `The ${what} 'DE*ION*${tag}9' in the proof is invalid for its owner 'DE*GEF'!`);
        groups('member-of-another-operator', `Refuses a ${what} of an operator naming a member of another one.`, [ group(`DE*GEF*${tag}9`, { [members]: [ foreign ] }) ], `The ${what} 'DE*GEF*${tag}9' in the proof is invalid for its owner 'DE*GEF'!`);

        ofProvider(`${id}-of-another-provider`, `Refuses a ${what} of another provider among those of DE-GDF.`,
                   (one, gef, gdf) => { gdf[array] = [ ...(gdf[array] ?? []).filter(item => item['@id'] === 'DE*GDF*PG_FAV'), group(`DE*TNM*${tag}1`, { [members]: [ own ] }) ]; },
                   `The ${what} 'DE*TNM*${tag}1' in the proof is invalid for its owner 'DE-GDF'!`, { plan: { ...both, ...provider({ [array]: 'complete' }) } });

    }

    ofOperator('evse-group-of-an-operator-not-asked-for', 'Refuses an invalid group of another operator the proof gives, though none of its groups could cover the EVSE.',
               one => { one.chargingStationOperators[1].chargingPoolGroups[0].chargingPoolIds = [ 'DE*GEF*P1' ]; },
               "The charging pool group 'DE*ION*PG1' in the proof is invalid for its owner 'DE*ION'!", { plan: operators({}, { 'DE*ION': { chargingPoolGroups: 'complete' } }) });


    // ---- The offers of the operator

    const OPERATOR = "of the operator 'DE*GEF'";
    const EG1      = { EVSEGroupIds: [ 'DE*GEF*EG1' ] };

    ofOperator('offers-empty', 'Refuses an empty array of offers of the operator, which is left out in written form.', (one, gef) => { gef.chargingTariffOffers = []; }, `The empty chargingTariffOffers array ${OPERATOR} must be omitted in written form!`);
    ofOperator('offer-naming-nothing', 'Refuses an offer of the operator naming no group and no operator.', (one, gef) => { delete gef.chargingTariffOffers[0].EVSEGroupIds; }, `Invalid charging tariff offer 'gef-evening' ${OPERATOR} in the proof: `);
    ofOperator('offer-discount-above-100', 'Refuses an offer of the operator with a discount above 100 percent.', (one, gef) => { gef.chargingTariffOffers[0].discount.percent = 101; }, `Invalid charging tariff offer 'gef-evening' ${OPERATOR} in the proof: `);
    ofOperator('offer-id-untrimmed', 'Refuses an offer of the operator whose identification has a space after it.', (one, gef) => { gef.chargingTariffOffers[0]['@id'] = 'gef-evening '; }, `Invalid charging tariff offer 'gef-evening ' ${OPERATOR} in the proof!`);
    ofOperator('offers-out-of-order', 'Refuses offers of the operator in another order than that of their identifications.', (one, gef) => { gef.chargingTariffOffers.reverse(); }, `The charging tariff offers ${OPERATOR} must be in strictly ascending ordinal order of their identifications!`);
    ofOperator('offer-twice', 'Refuses an offer of the operator given twice, GEF-EVENING and gef-evening.', (one, gef) => { gef.chargingTariffOffers.unshift(discount('GEF-EVENING', { EVSEGroupIds: [ 'DE*GEF*EG2' ] })); }, "The charging tariff offer 'gef-evening' must not be given twice in the proof!");
    ofOperator('offer-naming-another-operator', 'Refuses an offer of the operator naming another operator.', (one, gef) => { gef.chargingTariffOffers.push(discount('gef-z', { chargingStationOperatorIds: [ 'DE*ION' ] })); }, `The charging tariff offer 'gef-z' ${OPERATOR} must not name the operator 'DE*ION'!`);
    ofOperator('offer-station-group-not-given', 'Refuses an offer of the operator naming a charging station group the proof does not give.', (one, gef) => { gef.chargingTariffOffers.push(discount('gef-z', { chargingStationGroupIds: [ 'DE*GEF*SG_OTHER' ] })); },
               "The charging station group 'DE*GEF*SG_OTHER' of the charging tariff offer 'gef-z' is not given by the proof!");
    ofOperator('offer-pool-group-not-given', 'Refuses an offer of the operator naming a charging pool group the proof does not give.', (one, gef) => { gef.chargingTariffOffers.push(discount('gef-z', { chargingPoolGroupIds: [ 'DE*GEF*PG1' ] })); },
               "The charging pool group 'DE*GEF*PG1' of the charging tariff offer 'gef-z' is not given by the proof!");
    ofOperator('offer-group-unknown', 'Refuses an offer of the operator naming a group it does not have, all of its groups given: a reference of an operator is no weak one.', (one, gef) => { gef.chargingTariffOffers.push(discount('gef-z', { EVSEGroupIds: [ 'DE*GEF*EG_GONE' ] })); },
               "The EVSE group 'DE*GEF*EG_GONE' of the charging tariff offer 'gef-z' is not given by the proof!", { plan: operators({ EVSEGroups: 'complete' }) });
    ofOperator('offer-group-of-another-operator', 'Refuses an offer of the operator naming a group of another operator, though the proof gives it.', (one, gef) => { gef.chargingTariffOffers.push(discount('gef-z', { chargingPoolGroupIds: [ 'DE*ION*PG1' ] })); },
               "The charging pool group 'DE*ION*PG1' of the charging tariff offer 'gef-z' is not given by the proof!", { plan: operators({}, { 'DE*ION': { chargingPoolGroups: 'complete' } }) });

    // At the edges of their time, both ends included.

    const between = (first, second) => (one, gef) => { gef.chargingTariffOffers = [ discount('gef-a', { ...EG1, ...first }), discount('gef-b', { ...EG1, ...second }) ]; };

    ofOperator('offers-overlap-at-one-moment', 'Refuses two offers of the operator of which one ends at the moment the other begins: both ends are included, so they overlap.',
               between({ notAfter: '2026-10-17T18:05:00.000Z' }, { notBefore: '2026-10-17T18:05:00.000Z' }), "The charging tariff offers 'gef-a' and 'gef-b' of the operator 'DE*GEF' overlap at the EVSE 'DE*GEF*E1*1'!");
    ofOperator('offers-overlap-elsewhen', 'Refuses two offers of the operator overlapping at another time than the one asked for.',
               between({ notBefore: '2027-01-01T00:00:00.000Z' }, { notBefore: '2027-02-01T00:00:00.000Z' }), "The charging tariff offers 'gef-a' and 'gef-b' of the operator 'DE*GEF' overlap at the EVSE 'DE*GEF*E1*1'!");
    taken('offers-one-after-the-other', 'Takes two offers of the operator, one beginning a millisecond after the other ended, asked for at that end.', operatorOnly.network,
          between({ notAfter: '2026-10-17T18:05:00.000Z' }, { notBefore: '2026-10-17T18:05:00.001Z' }), operators(),
          resultOf({ operatorCoveringOfferIds: [ 'gef-a', 'gef-b' ], operatorApplicableOfferIds: [ 'gef-a' ], applicableOfferIds: [ 'gef-a' ] }));
    taken('offer-begins-now', 'Takes an offer of the operator beginning at the moment asked for: it applies.', operatorOnly.network,
          between({ notAfter: '2026-10-17T18:04:59.999Z' }, { notBefore: '2026-10-17T18:05:00.000Z' }), operators(),
          resultOf({ operatorCoveringOfferIds: [ 'gef-a', 'gef-b' ], operatorApplicableOfferIds: [ 'gef-b' ], applicableOfferIds: [ 'gef-b' ] }));
    taken('offers-of-ad-hoc-and-contract', 'Takes two offers of the operator at the same time, one of ad hoc sessions, one of those with a contract: both apply, as which session it is, is open.', operatorOnly.network,
          between({ sessions: 'adHoc' }, { sessions: 'contract' }), operators(),
          resultOf({ operatorCoveringOfferIds: [ 'gef-a', 'gef-b' ], operatorApplicableOfferIds: [ 'gef-a', 'gef-b' ], applicableOfferIds: [ 'gef-a', 'gef-b' ] }));
    taken('operator-without-offers', 'Takes an operator without offers: the array is left out.', operatorOnly.network, (one, gef) => { delete gef.chargingTariffOffers; }, operators(),
          resultOf({ operatorCoveringOfferIds: [], operatorApplicableOfferIds: [], applicableOfferIds: [] }));


    // ---- The offers of the provider

    const OF_PROVIDER = "of the e-mobility provider 'DE-GDF'";
    const added       = (...offers) => (one, gef, gdf) => { gdf.chargingTariffOffers.push(...offers); };

    ofProvider('provider-offers-empty', 'Refuses an empty array of offers of the provider.', (one, gef, gdf) => { gdf.chargingTariffOffers = []; }, `The empty chargingTariffOffers array ${OF_PROVIDER} must be omitted in written form!`);
    ofProvider('provider-offer-naming-nothing', 'Refuses an offer of the provider naming no group and no operator.', added(discount('gdf-z', {})), `Invalid charging tariff offer 'gdf-z' ${OF_PROVIDER} in the proof: `);
    ofProvider('provider-offers-out-of-order', 'Refuses offers of the provider in another order than that of their identifications.', (one, gef, gdf) => { gdf.chargingTariffOffers.reverse(); }, `The charging tariff offers ${OF_PROVIDER} must be in strictly ascending ordinal order of their identifications!`);
    ofProvider('provider-offer-of-the-operator', 'Refuses an offer of the provider with the identification of one of the operator, GEF-Evening.', (one, gef, gdf) => { gdf.chargingTariffOffers.unshift(discount('GEF-Evening', { chargingStationOperatorIds: [ 'DE*GEF' ] })); }, "The charging tariff offer 'GEF-Evening' must not be given twice in the proof!");
    ofProvider('provider-offer-naming-sessions', 'Refuses an offer of the provider naming sessions: all of a provider are with a contract.', added(discount('gdf-z', { chargingStationOperatorIds: [ 'DE*GEF' ], sessions: 'contract' })), `The charging tariff offer 'gdf-z' ${OF_PROVIDER} must name neither sessions nor e-mobility providers!`);
    ofProvider('provider-offer-naming-a-provider', 'Refuses an offer of the provider naming an e-mobility provider, itself.', added(discount('gdf-z', { chargingStationOperatorIds: [ 'DE*GEF' ], eMobilityProviderIds: [ 'DE-GDF' ] })), `The charging tariff offer 'gdf-z' ${OF_PROVIDER} must name neither sessions nor e-mobility providers!`);
    taken('provider-without-offers', 'Takes a provider without offers: the array is left out.', withProvider.network, (one, gef, gdf) => { delete gdf.chargingTariffOffers; }, both, resultOf({ providerPresent: true }), PROVIDER);

    for (const { id, what, array, tag } of KINDS) {

        const names     = { 'EVSE group': 'EVSEGroupIds', 'charging station group': 'chargingStationGroupIds', 'charging pool group': 'chargingPoolGroupIds' }[what];
        const naming    = (groupId) => added(discount('gdf-z', { [names]: [ groupId ] }));
        const NEITHER   = (groupId) => `The proof neither gives the ${what} '${groupId}' of the charging tariff offer 'gdf-z' nor proves its absence!`;
        const alpha     = (one)     => { one.eMobilityProviders[0][array] = [ group(`DE*ABC*${tag}1`, { [KINDS.find(kind => kind.array === array).members]: [ KINDS.find(kind => kind.array === array).own ] }) ]; };
        const withAlpha = (plan)    => ({ ...both, ...provider({}, { 'DE-ABC': plan }) });

        // The absence of DE*GEF*..._GONE takes its groups complete and no provider DE*GEF: the providers before and after its spellings.
        ofProvider(`provider-${id}-of-the-operator-pruned`, `Refuses an offer of the provider naming a ${what} of the operator which the proof does not give, those of the operator pruned or partial.`,
                   naming(`DE*GEF*${tag}_GONE`), NEITHER(`DE*GEF*${tag}_GONE`), { plan: { ...both, ...provider({}, { 'DE-ABC': {}, DEZZZ: {} }) } });
        ofProvider(`provider-${id}-of-an-unknown-party`, `Refuses an offer of the provider naming a ${what} of a party the proof neither gives nor proves absent.`, naming(`DE*FFE*${tag}1`), NEITHER(`DE*FFE*${tag}1`));
        ofProvider(`provider-${id}-of-another-provider-pruned`, `Refuses an offer of the provider naming a ${what} of another provider the proof gives with its groups pruned.`,
                   (one, gef, gdf) => { alpha(one); naming(`DE*ABC*${tag}_GONE`)(one, gef, gdf); }, NEITHER(`DE*ABC*${tag}_GONE`), { plan: withAlpha({}) });
        taken(`provider-${id}-of-another-provider-absent`, `Takes an offer of the provider naming a ${what} another provider does not have, all of the groups of that one given.`, withProvider.network,
              (one, gef, gdf) => { alpha(one); naming(`DE*ABC*${tag}_GONE`)(one, gef, gdf); }, withAlpha({ [array]: 'complete' }),
              resultOf({ providerPresent: true, providerCoveringOfferIds: [ 'gdf-fav-10' ], providerApplicableOfferId: 'gdf-fav-10', applicableOfferIds: [ 'gef-evening', 'gdf-fav-10' ] }), PROVIDER);
        taken(`provider-${id}-of-another-provider`, `Takes an offer of the provider naming a ${what} of another provider the proof gives: it covers the EVSE.`, withProvider.network,
              (one, gef, gdf) => { alpha(one); naming(`DE*ABC*${tag}1`)(one, gef, gdf); }, withAlpha({ [array]: 'complete' }),
              resultOf({ providerPresent: true, providerCoveringOfferIds: [ 'gdf-fav-10', 'gdf-z' ], providerApplicableOfferId: 'gdf-fav-10', applicableOfferIds: [ 'gef-evening', 'gdf-fav-10' ] }), PROVIDER);

    }


    // ---- The absence of the provider asked for, among DE-ABC (0), DE-GDF (1), DEZZZ (2) and NL-TNM (3)

    const showing = (...given) => ({ ...operators(), eMobilityProviders: { ids: given } });
    const ABSENT  = (id) => `The proof neither gives the e-mobility provider '${id}' nor proves its absence!`;
    const absent  = (id, description, asked, plan, change, network = withProvider.network) => taken(`provider-absent-${id}`, description, network, change, plan, resultOf(), { eMobilityProviderId: asked });
    /** Refused as it stands, taken by its control, which gives what `proving` shows. */
    const open    = (id, description, asked, plan, proving, change) =>
        ofProvider(`provider-absence-${id}`, description, change, ABSENT(asked),
                   { plan, query: { eMobilityProviderId: asked }, control: labelled(`provider-absence-${id}-control`, withProvider.network, undefined, proving) });
    const ALL     = { ...operators(), eMobilityProviders: 'complete' };

    absent('before-the-first', 'Takes AT-AAA as absent: DE-ABC is the first provider.', 'AT-AAA', showing('DE-ABC'));
    absent('after-the-last',   'Takes PL-ZZZ as absent: NL-TNM is the last provider.',  'PL-ZZZ', showing('NL-TNM'));
    absent('of-all',           'Takes DE-FFE as absent: all providers are given.',      'DE-FFE', ALL);
    open('pruned',        'Refuses the absence of a provider where the providers are pruned.',           'DE-FFE', operators(),       ALL);
    open('not-the-first', 'Refuses the absence of AT-AAA where the second provider is the first given.', 'AT-AAA', showing('DE-GDF'), showing('DE-ABC'));
    open('not-the-last',  'Refuses the absence of PL-ZZZ where the last but one is the last given.',     'PL-ZZZ', showing('DEZZZ'),  showing('NL-TNM'));
    open('not-next-to-each-other', 'Refuses the absence of DE-FFE between DE-ABC (0) and DEZZZ (2), of which one is left out.', 'DE-FFE', showing('DE-ABC', 'DEZZZ'), showing('DE-ABC', 'DE-GDF', 'DEZZZ'));
    open('of-an-empty-array', 'Refuses the absence of a provider by an empty array of providers, which is left out in written form.', 'DE-FFE', ALL, ALL, one => { one.eMobilityProviders = []; });
    ofProvider('provider-absence-left-out', 'Refuses the absence of DE-GDF, a provider of the network the proof leaves out: its neighbours DE-ABC (0) and DEZZZ (2) are given.', undefined, ABSENT('DE-GDF'), { plan: showing('DE-ABC', 'DEZZZ') });

}
