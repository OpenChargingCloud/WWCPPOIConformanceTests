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

import { CSHARP, TYPESCRIPT, fail } from './config.mjs';


const KNOWN_IMPLEMENTATIONS = new Set([ CSHARP, TYPESCRIPT ]);
const KNOWN_CAPABILITIES    = new Set([ 'signing', 'evidenceChain', 'trustedArchive', 'ptbCalibrationCertificate', 'erasedStatements' ]);

/**
 * Expected top-level arrays, minimum entry counts, and optional `expected` enum for each golden vector file.
 * Guards against silent schema drift between the generator and the three conformance harnesses.
 */
const FILE_SCHEMAS = {
    'poi-canonical-json.json': {
        lists: {
            vectors:            { min: 50 },
            invalidInputs:      { min: 20 },
            invalidUTF8Inputs:  { min: 9 },
        },
    },
    'poi-encodings.json': {
        lists: {
            base64:             { min: 1 },
            base64Invalid:      { min: 1 },
            base45:             { min: 1 },
            base45Invalid:      { min: 1 },
        },
    },
    'poi-specification.json': {
        lists: {
            contents:           { min: 1 },
            skeletons:          { min: 1 },
            commits:            { min: 1 },
            keys:               { min: 1 },
            signatures:         { min: 7 },
            invalidSignatures:  { min: 1 },
            priceStatements:    { min: 1 },
            trustAnchors:       { min: 1 },
        },
    },
    'poi-trust.json': {
        lists: {
            stationProofs:      { min: 15, expected: [ 'accepted', 'refused' ] },
            keyStatementChains: { min: 25, expected: [ 'accepted', 'refused' ] },
            offerProofs:        { min: 15, expected: [ 'accepted', 'refused' ], control: true },
            trustAnchors:       { min: 8, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-history.json': {
        requiredStrings: [ 'run', 'at' ],
        lists: {
            versions:           { min: 10 },
            commits:            { min: 40 },
            checkpoints:        { min: 1 },
            checkpointProofs:   { min: 1 },
            priceStatements:    { min: 1 },
            trustAnchors:       { min: 1 },
            stationProofs:      { min: 4, expected: [ 'accepted' ] },
            keyStatementChains: { min: 1, expected: [ 'accepted', 'refused' ] },
            replays:            { min: 1 },
        },
    },
    'poi-refusals.json': {
        requiredStrings: [ 'run' ],
        lists: {
            vectors:            { min: 30, expected: [ 'refused' ] },
        },
    },
    'poi-histories.json': {
        lists: {
            histories:          { min: 1 },
            replays:            { min: 300, expected: [ 'accepted', 'refused' ], control: true },
            anchoredSnapshots:  { min: 1, expected: [ 'accepted', 'refused' ], control: true },
            headSelections:     { min: 8, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-qidigital.json': {
        requiredStrings: [ 'run', 'at' ],
        lists: {
            vectors:            { min: 1,  expected: [ 'accepted', 'refused' ], control: true },
            bundles:            { min: 12, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-verifier.json': {
        requiredStrings: [ 'run' ],
        lists: {
            vectors:            { min: 350, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-evtaler.json': {
        requiredStrings: [ 'run' ],
        lists: {
            vectors:            { min: 50, expected: [ 'priced', 'notPriced' ] },
            payURIs:            { min: 10, expected: [ 'accepted', 'refused' ] },
            steps:              { min: 10, expected: [ 'accepted', 'refused' ] },
            signedMeterValues:  { min: 6,  expected: [ 'accepted', 'refused' ] },
            contractTerms:      { min: 10, expected: [ 'accepted', 'refused' ] },
            settlements:        { min: 8,  expected: [ 'accepted', 'refused' ] },
        },
    },
    'poi-tariffs.json': {
        lists: {
            vectors:            { min: 80, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-status.json': {
        lists: {
            statements:         { min: 14, expected: [ 'accepted', 'refused' ], control: true },
            pointInTime:        { min: 10, expected: [ 'accepted', 'refused' ], control: true },
            availability:       { min: 12, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-discovery.json': {
        lists: {
            trustLists:         { min: 130, expected: [ 'accepted', 'refused' ], control: true },
            reviews:            { min: 10, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
    'poi-lifecycle.json': {
        lists: {
            absenceProofs:      { min: 10, expected: [ 'accepted', 'refused' ], control: true },
            archiveSegments:    { min: 8,  expected: [ 'accepted', 'refused' ], control: true },
            evidenceRecords:    { min: 8,  expected: [ 'accepted', 'refused' ], control: true },
            epochRecoveries:    { min: 8,  expected: [ 'accepted', 'refused' ], control: true },
            evidenceChains:     { min: 12, expected: [ 'accepted', 'refused' ], control: true },
            trustedArchiveSegments: { min: 8, expected: [ 'accepted', 'refused' ], control: true },
        },
    },
};

function checkStringArray(value, allowed, where, field) {
    if (!Array.isArray(value))
        fail(`${where}: '${field}' must be an array`);
    for (const item of value)
        if (typeof item !== 'string' || !allowed.has(item))
            fail(`${where}: '${field}' contains unknown value '${String(item)}'`);
}

/**
 * A refusal names why it is refused: the `reason` both implementations give, or, where they word it otherwise, the
 * `reasons` of each implementation it applies to, by its name - never both. Where its list checks a control (what the
 * refusal changes given otherwise, taken), it gives it.
 */
function checkRefusal(item, spec, where) {

    const nonEmpty = (value) => typeof value === 'string' && value.length > 0;

    if (item.reason !== undefined && item.reasons !== undefined)
        fail(`${where}: a refusal names its 'reason' or its 'reasons', not both`);

    if (item.reasons !== undefined) {
        if (item.reasons === null || typeof item.reasons !== 'object' || Array.isArray(item.reasons))
            fail(`${where}: 'reasons' must be an object of the reasons of each implementation`);
        for (const [ implementation, reason ] of Object.entries(item.reasons)) {
            if (!KNOWN_IMPLEMENTATIONS.has(implementation))
                fail(`${where}: 'reasons' names the unknown implementation '${implementation}'`);
            if (!nonEmpty(reason))
                fail(`${where}: the reason of '${implementation}' must be a nonempty text`);
        }
        for (const implementation of KNOWN_IMPLEMENTATIONS)
            if (!(item.notApplicable ?? []).includes(implementation) && !(implementation in item.reasons))
                fail(`${where}: 'reasons' names no reason of '${implementation}'`);
        if (new Set(Object.values(item.reasons)).size === 1 && Object.keys(item.reasons).length > 1)
            fail(`${where}: every implementation gives the same reason: name it as 'reason'`);
    }
    else if (!nonEmpty(item.reason))
        fail(`${where}: a refusal names its 'reason' (or 'reasons'), as a nonempty text`);

    if (spec.control === true && item.control === undefined)
        fail(`${where}: a refusal of this list gives its 'control'`);

}

/**
 * Validates every generated vector file against its structural schema and enforces global ID uniqueness across all
 * vector files and lists.
 */
export function validateOutputs(outputs) {

    const globalIds = new Map();

    for (const [ fileName, doc ] of Object.entries(outputs)) {

        const schema = FILE_SCHEMAS[fileName] ?? fail(`no schema registered for generated vector file '${fileName}'`);

        if (typeof doc.specification !== 'string' || doc.specification.length === 0)
            fail(`${fileName}: missing or empty top-level 'specification'`);
        if (typeof doc.description !== 'string' || doc.description.length === 0)
            fail(`${fileName}: missing or empty top-level 'description'`);

        for (const field of schema.requiredStrings ?? [])
            if (typeof doc[field] !== 'string' || doc[field].length === 0)
                fail(`${fileName}: missing or empty top-level '${field}'`);

        for (const [ listName, spec ] of Object.entries(schema.lists)) {

            const list = doc[listName];
            if (!Array.isArray(list) || list.length < spec.min)
                fail(`${fileName}: expected at least ${spec.min} entries in '${listName}', got ${Array.isArray(list) ? list.length : 'non-array'}`);

            for (const item of list) {

                if (item === null || typeof item !== 'object' || typeof item.id !== 'string' || item.id.trim().length === 0)
                    fail(`${fileName}:${listName}: vector is missing a nonempty string 'id'`);

                const where = `${fileName}:${listName}#${item.id}`;
                const prior = globalIds.get(item.id);
                if (prior !== undefined)
                    fail(`duplicate vector id '${item.id}' in ${where} (already used in ${prior})`);
                globalIds.set(item.id, `${fileName}:${listName}`);

                if (spec.expected !== undefined && !spec.expected.includes(item.expected))
                    fail(`${where}: expected must be one of ${spec.expected.join(', ')}, got '${String(item.expected)}'`);

                if (item.expected === 'refused')
                    checkRefusal(item, spec, where);

                if (item.requires !== undefined)
                    checkStringArray(item.requires, KNOWN_CAPABILITIES, where, 'requires');

                if (item.notApplicable !== undefined)
                    checkStringArray(item.notApplicable, KNOWN_IMPLEMENTATIONS, where, 'notApplicable');

                if (item.knownDeviations !== undefined) {
                    checkStringArray(item.knownDeviations, KNOWN_IMPLEMENTATIONS, where, 'knownDeviations');
                    if (item.knownDeviations.length > 0 && (typeof item.deviation !== 'string' || !item.deviation.startsWith('docs/implementation-deviations.md#')))
                        fail(`${where}: 'knownDeviations' requires a 'deviation' link into docs/implementation-deviations.md`);
                }

            }

        }

    }

    for (const fileName of Object.keys(FILE_SCHEMAS))
        if (!(fileName in outputs))
            fail(`expected generated vector file '${fileName}' was not produced`);

}
