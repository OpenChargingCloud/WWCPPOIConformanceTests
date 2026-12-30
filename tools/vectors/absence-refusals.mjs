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
import { canonical, copyOf, effectiveTreeOf } from '../lib/encoding.mjs';
import { quoted } from '../lib/io.mjs';

/**
 * What a general proof of absence (14.12) is refused for, a query or a tree malformed one way each, and what is taken at
 * their edges. Each is checked against the effectiveTree ETag of the very network it proves of, so that nothing but what it
 * is about is wrong: no signature covers these networks, and a network whose tree is malformed leads to the root it has.
 * `network` holds the charging station DE*GEF*S1 of DE*GEF*P1 with the EVSEs DE*GEF*E1*1, *3 and *5, and DE*GEF*S2 beside it;
 * `makeProof` makes a proof of it, `partial` a child array of some leaves with their audit paths, `pruned` the
 * skeleton of an entity.
 */
export function absenceRefusals({ basis, network, makeProof, partial, pruned, pathToS1 }) {

    quoted(SPEC, 'target `@id` spellings (`targetIds`, 1 to 16 non-empty strings', 'how many targets a proof of absence takes, 14.12');
    quoted(SPEC, '`childArray` is a complete `JArray` (whose children\'s `@id`s are in strict ordinal order) and contains no element', 'the rule of a complete child array, 14.12');
    quoted(SPEC, 'one is `{"@merkleRoot": "<hex of H(\\"\\")>", "@size": 0}`', 'the skeleton of an empty child array, 8.2');

    const vectors = [];
    const ABSENT  = 'DE*GEF*E1*2';

    const operatorOf = (net) => net.chargingStationOperators[0];
    const poolOf     = (net) => operatorOf(net).chargingPools[0];
    const stationOf  = (net) => poolOf(net).chargingStations[0];

    /** A copy of the network, changed. */
    const changed = (change, of = network) => {
        const net = copyOf(of);
        change(net);
        return net;
    };

    /** A query of a network given completely, or as `given` gives it, against the ETag of its tree. */
    const query = ({ net = network, given = net, path = pathToS1, childArray = 'EVSEs', targetIds = [ ABSENT ], ...more } = {}) => ({
        roamingNetworkId: 'rn-life',
        expectedETag:     `effectiveTree:sha256:hex:${effectiveTreeOf(net, 'sha256')}`,
        proof:            canonical(makeProof(given, false)),
        path,
        childArray,
        targetIds,
        ...more,
    });

    /** The network with the EVSEs of DE*GEF*S1 given by the leaves of the given indices, in this order. */
    const someEVSEs = (net, ...indices) => changed(given => {
        stationOf(given).EVSEs = partial(stationOf(net).EVSEs, 'EVSEs', indices.map(index => ({ index, entity: stationOf(net).EVSEs[index] })));
    }, net);

    /** The network with the charging pools of DE*GEF given by the first leaf alone. */
    const firstPool = (net) => changed(given => {
        operatorOf(given).chargingPools = partial(operatorOf(net).chargingPools, 'chargingPools', [ { index: 0, entity: poolOf(net) } ]);
    }, net);

    const whole = query();

    const taken = (id, description, given, resolutions, name) =>
        vectors.push({ id: `lifecycle-absence-${id}`, description, basis, expected: 'accepted', ...(name === undefined ? {} : deviation(name)), ...given,
                       result: { trustSource: 'checkpoint-etag', resolutions } });

    /** `reason` as both word it, or [ WWCP_POI3, WWCP_POI.TS ]. */
    const refused = (id, description, given, reason, name, control = whole) =>
        vectors.push({ id: `lifecycle-absence-refused-${id}`, description, basis, expected: 'refused',
                       ...(Array.isArray(reason) ? { reasons: { [CSHARP]: reason[0], [TYPESCRIPT]: reason[1] } } : { reason }),
                       ...(name === undefined ? {} : deviation(name)), ...given, control });

    const complete = (targetId, arraySize = 3) => ({ targetId, proofForm: 'complete-array', arraySize });


    // ---- The targets: 1 to 16, none empty, none twice

    const TARGETS    = 'Absence proof targetIds must hold 1 to 16 distinct non-empty trimmed strings!';
    const sixteen    = Array.from({ length: 16 }, (_, index) => `DE*GEF*E9*${10 + index}`);

    taken('sixteen-targets',      'Proves the absence of 16 EVSEs, as many as one proof takes.',                                 query({ targetIds: sixteen }), sixteen.map(id => complete(id)));
    taken('targets-out-of-order', 'Proves the absence of two EVSEs asked for in descending order, resolved in the ordinal one.', query({ targetIds: [ 'DE*GEF*E1*9', ABSENT ] }), [ complete(ABSENT), complete('DE*GEF*E1*9') ]);
    taken('ordinal-not-numeric',  'Proves the absence of DE*GEF*E1*10 between DE*GEF*E1*1 and DE*GEF*E1*3: the order is ordinal, not numeric.',
          query({ given: someEVSEs(network, 0, 1), targetIds: [ 'DE*GEF*E1*10' ] }),
          [ { targetId: 'DE*GEF*E1*10', proofForm: 'between-adjacent', arraySize: 3, lowerBoundId: 'DE*GEF*E1*1', upperBoundId: 'DE*GEF*E1*3' } ]);

    refused('no-targets',         'Refuses a query of no targets.',                         query({ targetIds: [] }),                              TARGETS);
    refused('seventeen-targets',  'Refuses a query of 17 targets.',                         query({ targetIds: [ ...sixteen, 'DE*GEF*E9*99' ] }),  TARGETS);
    refused('empty-target',       'Refuses a query of an empty target.',                    query({ targetIds: [ ABSENT, '' ] }),                  [ TARGETS, 'Absence proof targetIds must hold non-empty trimmed strings!' ]);
    refused('untrimmed-target',   'Refuses a query of a target with a space behind it.',    query({ targetIds: [ `${ABSENT} ` ] }),                [ TARGETS, 'Absence proof targetIds must hold non-empty trimmed strings!' ]);
    refused('target-twice',       'Refuses a query naming a target twice.',                 query({ targetIds: [ ABSENT, ABSENT ] }),              [ TARGETS, `Duplicate targetId '${ABSENT}' in absence proof query!` ]);


    // ---- The path to the parent

    const STEP      = 'Invalid absence proof path step!';
    const step      = (index, more) => pathToS1.map((one, at) => at === index ? { ...one, ...more } : one);
    /** The path to a charging station of the charging pool DE*GEF*P9, which the operator does not have. */
    const beyondP9  = (more) => [ ...step(1, { id: 'DE*GEF*P9' }).slice(0, 2), { ...pathToS1[2], ...more } ];
    const absentP9  = query({ path: beyondP9() });
    /** The operator with a second charging pool. */
    const twoPools  = changed(net => operatorOf(net).chargingPools.push({ ...without(poolOf(net), 'chargingStations'), '@id': 'DE*GEF*P5' }));

    refused('path-unknown-array',             'Refuses a path through an array of the operator that is no child array: brands.',   query({ path: step(1, { childArray: 'brands' }) }),   [ "Unknown child array 'brands' at path depth 1!", "Unknown child array 'brands' on kind 'chargingStationOperator'!" ]);
    refused('path-empty-id',                  'Refuses a path naming a charging pool without an @id.',                             query({ path: step(1, { id: '' }) }),                  [ "Unknown child array 'chargingPools' at path depth 1!", STEP ]);
    refused('path-untrimmed-id',              'Refuses a path naming a charging pool with a space behind its @id.',                query({ path: step(1, { id: 'DE*GEF*P1 ' }) }),        [ "Unknown child array 'chargingPools' at path depth 1!", STEP ]);
    refused('path-pruned-array',              'Refuses a path through charging pools given pruned: neither present nor absent.',
            query({ given: changed(net => { operatorOf(net).chargingPools = pruned(operatorOf(network), 'charging station operator').chargingPools; }) }),
            [ "Ancestor 'DE*GEF*P1' in 'chargingPools' is neither present nor proven absent!", "Child array 'chargingPools' is pruned ('@merkleRoot' only) and proves nothing about 'DE*GEF*P1'!" ]);
    refused('path-gap',                       'Refuses a path naming DE*GEF*P9, of two charging pools the first given alone: it could be the second.',
            query({ net: twoPools, given: firstPool(twoPools),
                    path: step(1, { id: 'DE*GEF*P9' }) }),
            [ "Ancestor 'DE*GEF*P9' in 'chargingPools' is neither present nor proven absent!", "Partial child array 'chargingPools' does not bound target 'DE*GEF*P9' (missing adjacent index or boundary leaf)!" ]);
    refused('path-unknown-array-below-absent', 'Refuses a path going on through an unknown child array below the absent charging pool DE*GEF*P9.', query({ path: beyondP9({ childArray: 'brands' }) }), [ "Unknown child array 'brands' at path depth 2!", "Unknown child array 'brands' on kind 'chargingPool'!" ], undefined, absentP9);
    refused('path-empty-id-below-absent',     'Refuses a path going on to a charging station without an @id below the absent charging pool DE*GEF*P9.', query({ path: beyondP9({ id: '' }) }), [ "Unknown child array 'chargingStations' at path depth 2!", STEP ], undefined, absentP9);
    refused('path-untrimmed-id-below-absent', 'Refuses a path going on to a charging station with a space behind its @id below the absent charging pool DE*GEF*P9: the rest of the request is checked all the same, as above it.',
            query({ path: beyondP9({ id: 'DE*GEF*S1 ' }) }), STEP, 'absence-path-below-absent-ancestor', absentP9);
    refused('path-station-twice',             'Refuses a path through charging stations naming DE*GEF*S1 twice, the EVSE asked for only at the second: what is absent of one of them is not absent.',
            query({ net: changed(net => {
                poolOf(net).chargingStations = [ stationOf(net), { ...stationOf(net), EVSEs: [ { ...stationOf(net).EVSEs[0], '@id': ABSENT } ] } ];
            }) }),
            "Complete child array 'chargingStations' is not in strict ordinal @id order!", 'absence-path-out-of-order');


    // ---- The network and the ETag

    refused('another-network',         'Refuses the proof of rn-life asked for as one of rn-other.', query({ roamingNetworkId: 'rn-other' }),
            [ "Absence proof names roaming network 'rn-life', expected 'rn-other'!", "Absence proof roamingNetwork '@id' does not match 'rn-other'!" ]);
    refused('network-without-id',      'Refuses the proof of a roaming network without an @id.', query({ net: without(network, '@id') }),
            [ "Absence proof names roaming network '', expected 'rn-life'!", "Absence proof roamingNetwork '@id' does not match 'rn-life'!" ]);
    refused('network-id-number',       "Refuses the proof of a roaming network whose @id is the number 1, asked for as the one of '1'.", query({ net: { ...network, '@id': 1 }, roamingNetworkId: '1' }),
            "Absence proof roamingNetwork '@id' does not match '1'!", 'absence-network-id-number');
    refused('etag-of-another-format',  'Refuses the json ETag of the version in place of its effectiveTree ETag.', { ...whole, expectedETag: `json:sha256:hex:${effectiveTreeOf(network, 'sha256')}` },
            'must be an effectiveTree ETag!');


    // ---- A complete child array: its children in the strict ordinal order of their @ids

    const evses = (change) => query({ net: changed(net => { stationOf(net).EVSEs = change(stationOf(net).EVSEs); }) });

    taken('empty-complete-array', 'Proves the absence of DE*GEF*E1*2 by the EVSEs of DE*GEF*S1 given completely, an empty array: it contains no element of that @id, and its tree is the one of an empty child array (8.2).',
          evses(() => []), [ complete(ABSENT, 0) ], 'absence-empty-complete-array');

    refused('complete-target-present', 'Refuses the absence of an EVSE the complete child array holds.', query({ targetIds: [ 'DE*GEF*E1*3' ] }), "Target 'DE*GEF*E1*3' is present in complete child array 'EVSEs'!");
    refused('complete-one-target-present', 'Refuses the absence of two EVSEs of which the complete child array holds one.', query({ targetIds: [ ABSENT, 'DE*GEF*E1*3' ] }), "Target 'DE*GEF*E1*3' is present in complete child array 'EVSEs'!");
    refused('complete-out-of-order',   'Refuses EVSEs given completely, the last one first.', evses(([ first, second, third ]) => [ third, first, second ]),
            [ "Complete child array 'EVSEs' is not in strict ordinal @id order!", "Complete child array 'EVSEs' is not strictly sorted by '@id' in Unicode code-point order!" ]);
    refused('complete-child-twice',    'Refuses EVSEs given completely, the first one twice.', evses(([ first, ...rest ]) => [ first, first, ...rest ]),
            [ "Complete child array 'EVSEs' is not in strict ordinal @id order!", "Complete child array 'EVSEs' is not strictly sorted by '@id' in Unicode code-point order!" ]);
    refused('complete-child-without-id', 'Refuses EVSEs given completely, one without an @id: it could be the one asked for.', evses(([ first, ...rest ]) => [ without(first, '@id'), ...rest ]),
            [ "Invalid element in complete child array 'EVSEs'!", "Complete child array 'EVSEs' contains an entity without '@id'!" ]);
    refused('complete-child-id-number', 'Refuses EVSEs given completely, the @id of one a number.', evses(([ first, ...rest ]) => [ { ...first, '@id': 1 }, ...rest ]),
            [ "Invalid element in complete child array 'EVSEs'!", "Complete child array 'EVSEs' contains an entity without '@id'!" ]);


    // ---- A partial child array: leaves of strictly ascending indices and @ids, bounding every target

    const BOUND = (target) => `Partial child array 'EVSEs' does not bound target '${target}'`;
    /** The network with its EVSEs changed, and of them only the leaves of the given indices. */
    const leaves = (change, ...indices) => {
        const net = changed(one => { stationOf(one).EVSEs = change(stationOf(one).EVSEs); });
        return query({ net, given: someEVSEs(net, ...indices) });
    };

    taken('single-leaf', 'Proves the absence of the charging pools DE*GEF*P0 and DE*GEF*P2 by the one leaf of the one charging pool DE*GEF*P1.',
          query({ given: firstPool(network),
                  path: pathToS1.slice(0, 1), childArray: 'chargingPools', targetIds: [ 'DE*GEF*P0', 'DE*GEF*P2' ] }),
          [ { targetId: 'DE*GEF*P0', proofForm: 'before-first', arraySize: 1, upperBoundId: 'DE*GEF*P1' }, { targetId: 'DE*GEF*P2', proofForm: 'after-last', arraySize: 1, lowerBoundId: 'DE*GEF*P1' } ]);

    refused('partial-first-leaf-alone', 'Refuses the absence of DE*GEF*E1*2 behind the first of three leaves, the second not given.', query({ given: someEVSEs(network, 0) }), BOUND(ABSENT));
    refused('partial-last-leaf-alone',  'Refuses the absence of DE*GEF*E1*2 before the last of three leaves, the second not given.',  query({ given: someEVSEs(network, 2) }), BOUND(ABSENT));
    refused('partial-inner-leaf-before', 'Refuses the absence of DE*GEF*E1*2 before the second of three leaves, the first not given: only the leaf at index 0 has none before it.', query({ given: someEVSEs(network, 1) }), BOUND(ABSENT));
    refused('partial-inner-leaf-behind', 'Refuses the absence of DE*GEF*E1*4 behind the second of three leaves, the third not given.', query({ given: someEVSEs(network, 1), targetIds: [ 'DE*GEF*E1*4' ] }), BOUND('DE*GEF*E1*4'));
    refused('partial-one-target-unbound', 'Refuses the absence of two EVSEs of which the leaves bound one.', query({ given: someEVSEs(network, 0, 1), targetIds: [ ABSENT, 'DE*GEF*E1*4' ] }), BOUND('DE*GEF*E1*4'));
    refused('partial-out-of-order',     'Refuses leaves of ascending indices whose @ids descend: DE*GEF*E1*5, then DE*GEF*E1*1.', leaves(([ first, second, third ]) => [ third, first, second ], 0, 1),
            [ "Partial child array 'EVSEs' leaves are not in strict index and ordinal @id order!", "Leaves in partial child array 'EVSEs' are not strictly ordered by '@id'!" ]);
    refused('partial-child-twice',      'Refuses two leaves of the same @id.', leaves(([ first, ...rest ]) => [ first, first, ...rest ], 0, 1),
            [ "Partial child array 'EVSEs' leaves are not in strict index and ordinal @id order!", "Leaves in partial child array 'EVSEs' are not strictly ordered by '@id'!" ]);
    refused('partial-leaf-without-id',  'Refuses a leaf without an @id.', leaves(([ first, ...rest ]) => [ without(first, '@id'), ...rest ], 0, 1),
            [ "Invalid leaf in partial child array 'EVSEs'!", "Invalid leaf index or '@id' in partial child array 'EVSEs'!" ]);
    refused('partial-leaf-id-number',   'Refuses a leaf whose @id is a number.', leaves(([ first, ...rest ]) => [ { ...first, '@id': 1 }, ...rest ], 0, 1),
            [ "Invalid leaf in partial child array 'EVSEs'!", "Invalid leaf index or '@id' in partial child array 'EVSEs'!" ]);

    return vectors;

}
