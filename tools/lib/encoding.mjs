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

import { createHash } from 'node:crypto';
import { SPEC, fail } from './config.mjs';
import { bytesOf, sha256, utf8 } from './crypto.mjs';
import { source } from './io.mjs';


// ---- Canonical JSON, as far as the anchors need it --------------------------------------------------------------------
//
// Numbers stay the text they are written as (JSON.parse with the source text of its values): the C# implementation
// writes them canonically already. Strings are written as Styx writes them for what the frozen run holds; anything this
// script does not know how Styx writes it is refused, never guessed.

const RAW = Symbol('raw number');

const parseRaw = (text) => JSON.parse(text, (_key, value, context) => typeof value === 'number' ? { [RAW]: context.source } : value);

/** A number as JavaScript holds it, of one read with parseRaw() or given as one. */
const numberOf = (value) => value?.[RAW] !== undefined ? Number(value[RAW]) : value;

/** Deep copy of a parsed JSON tree preserving RAW number boxes. */
const copyOf = (value) => Array.isArray(value)                              ? value.map(copyOf)
                        : value !== null && typeof value === 'object'       ? (value[RAW] !== undefined ? { [RAW]: value[RAW] } : Object.fromEntries(Object.entries(value).map(([ key, item ]) => [ key, copyOf(item) ])))
                        :                                                     value;

function canonicalString(text) {
    let result = '"';
    for (const char of text) {
        const code = char.codePointAt(0);
        if      (char === '"')    result += '\\"';
        else if (char === '\\')   result += '\\\\';
        else if (char === '\n')   result += '\\n';
        else if (char === '\r')   result += '\\r';
        else if (char === '\t')   result += '\\t';
        else if (code >= 0x20 && code < 0x7f) result += char;
        else if (char === '\b')   result += '\\b';
        else if (char === '\f')   result += '\\f';
        else if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0xfeff || code > 0xffff || /[\p{Zs}\p{Zl}\p{Zp}]/u.test(char))
            for (const unit of char.split(''))
                result += `\\u${unit.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
        else if (char === 'ü' || char === 'ä' || char === 'ö' || char === 'ß' || char === 'é' || char === '€' || code === 0x200b || char === '­') result += char;
        else fail(`canonical JSON of U+${code.toString(16).toUpperCase().padStart(4, '0')}: not known to this script, extend canonicalString()`);
    }
    return result + '"';
}

function canonical(value) {
    if (value === null)                return 'null';
    if (value === true)                return 'true';
    if (value === false)               return 'false';
    if (typeof value === 'string')     return canonicalString(value);
    if (typeof value === 'number') {
        if (!Number.isSafeInteger(value))
            fail(`canonical JSON of the number ${value}: give it as written, parseRaw()`);
        return String(value);
    }
    if (Array.isArray(value))          return '[' + value.map(canonical).join(',') + ']';
    if (value[RAW] !== undefined) {
        if (/[eE+]/.test(value[RAW]) || /^-0(\.0+)?$/.test(value[RAW]))
            fail(`canonical JSON of the number ${value[RAW]}: not written canonically`);
        return value[RAW];
    }
    return '{' + Object.keys(value).sort().map(key => canonicalString(key) + ':' + canonical(value[key])).join(',') + '}';
}


// ---- Deterministic CBOR (RFC 8949, 4.2.1) of what canonical() takes, as Styx writes the CBOR of a JSON document ---------
//
// A number with decimal places is a decimal fraction (tag 4), every other one an integer, beyond 64 bits a bignum (tags 2
// and 3); the keys of a map are in the bytewise order of their encodings, not in the order of canonical JSON.

function cborHead(major, value) {
    const n = BigInt(value);
    if (n < 24n)
        return Buffer.of(major << 5 | Number(n));
    const length = n < 0x100n ? 1 : n < 0x10000n ? 2 : n < 0x100000000n ? 4 : 8;
    return Buffer.concat([ Buffer.of(major << 5 | { 1: 24, 2: 25, 4: 26, 8: 27 }[length]), bytesOf(n, length) ]);
}

function cborInteger(n) {
    const magnitude = n < 0n ? -1n - n : n;
    if (magnitude < 1n << 64n)
        return cborHead(n < 0n ? 1 : 0, magnitude);
    const bytes = bytesOf(magnitude, Math.ceil(magnitude.toString(16).length / 2));
    return Buffer.concat([ cborHead(6, n < 0n ? 3 : 2), cborHead(2, bytes.length), bytes ]);
}

function cborNumber(text) {
    const [ , sign, integer, fraction ] = /^(-?)(\d+)(?:\.(\d+))?$/.exec(text) ?? fail(`deterministic CBOR of the number ${text}: not written canonically`);
    const mantissa = BigInt(sign + integer + (fraction ?? ''));
    return fraction === undefined
               ? cborInteger(mantissa)
               : Buffer.concat([ cborHead(6, 4), cborHead(4, 2), cborInteger(BigInt(-fraction.length)), cborInteger(mantissa) ]);
}

function cborOf(value) {
    if (value === null)                return Buffer.of(0xf6);
    if (value === true)                return Buffer.of(0xf5);
    if (value === false)               return Buffer.of(0xf4);
    if (typeof value === 'string')     return Buffer.concat([ cborHead(3, utf8(value).length), utf8(value) ]);
    if (typeof value === 'number')     return Number.isSafeInteger(value) ? cborInteger(BigInt(value)) : fail(`deterministic CBOR of the number ${value}: give it as written, parseRaw()`);
    if (Array.isArray(value))          return Buffer.concat([ cborHead(4, value.length), ...value.map(cborOf) ]);
    if (value[RAW] !== undefined)      return cborNumber(value[RAW]);
    const entries = Object.keys(value).map(key => [ cborOf(key), cborOf(value[key]) ]).sort(([ left ], [ right ]) => Buffer.compare(left, right));
    return Buffer.concat([ cborHead(5, entries.length), ...entries.flat() ]);
}


// ---- The effective tree of a version (8.2): skeletons and the tree hashes of RFC 9162 ---------------------------------
//
// For a version without templates and charging tariffs, whose effective content is its content (8.1): what the vectors
// of section 7 hold. The child arrays are read from the table of section 8.2 itself.

/** What the children of a child array are, where they have child arrays of their own: the parents of the table of 8.2. */
const CHILD_PARENTS = {
    chargingStationOperators:           'charging station operator',
    chargingPools:                      'charging pool',
    chargingStations:                   'charging station',
    eMobilityProviders:                 'e-mobility provider',
    gridOperators:                      'grid operator',
    parkingOperators:                   'parking operator',
    chargingStationManufacturers:       'charging station manufacturer',
    energyMeterManufacturers:           'energy meter manufacturer',
    transparencySoftwareManufacturers:  'transparency software manufacturer',
    conformityAssessmentBodies:         'conformity assessment body',
};

let childArraysOfSpec;

/** The child arrays of every parent, as the table of section 8.2 names them. */
function childArrays() {
    if (childArraysOfSpec !== undefined)
        return childArraysOfSpec;
    const text   = source(SPEC);
    const start  = text.indexOf('| Parent | Child arrays |');
    if (start < 0)
        fail(`${SPEC} no longer has the table of the child arrays of section 8.2`);
    childArraysOfSpec = {};
    for (const row of text.slice(start).split('\n').slice(2)) {
        if (!row.startsWith('| '))
            break;
        const [ , parent, arrays ] = row.split('|').map(cell => cell.trim());
        childArraysOfSpec[parent] = [ ...arrays.matchAll(/`([A-Za-z]+)`/g) ].map(match => match[1]);
    }
    for (const [ array, parent ] of Object.entries(CHILD_PARENTS))
        if (childArraysOfSpec[parent] === undefined || !Object.values(childArraysOfSpec).some(arrays => arrays.includes(array)))
            fail(`${SPEC}, section 8.2, no longer names the child array ${array} of ${parent}s`);
    return childArraysOfSpec;
}

const hashOf = (algorithm) => (bytes) => createHash(algorithm).update(bytes).digest();

/** The Merkle tree hash of RFC 9162, 2.1.1, of a list of byte strings. */
function mth(hash, leaves) {
    if (leaves.length === 0)
        return hash(Buffer.alloc(0));
    if (leaves.length === 1)
        return hash(Buffer.concat([ Buffer.of(0), leaves[0] ]));
    let k = 1;
    while (k * 2 < leaves.length)
        k *= 2;
    return hash(Buffer.concat([ Buffer.of(1), mth(hash, leaves.slice(0, k)), mth(hash, leaves.slice(k)) ]));
}

/** The skeleton of an entity (8.2): every child array replaced by the root and the size of the tree of its children. */
function skeletonOf(entity, parent, hash) {
    const skeleton = { ...entity };
    for (const array of childArrays()[parent] ?? [])
        if (entity[array] !== undefined)
            skeleton[array] = { '@merkleRoot': mth(hash, entity[array].map(child => utf8(canonical(skeletonOf(child, CHILD_PARENTS[array], hash))))).toString('hex'),
                                '@size':       entity[array].length };
    return skeleton;
}

/** The root of the tree of a version, its effectiveTree ETag: the digest of the skeleton of the roaming network. */
const effectiveTreeOf = (content, algorithm) => mth(hashOf(algorithm), [ utf8(canonical(skeletonOf(content, 'roaming network', hashOf(algorithm)))) ]).toString('hex');

/** The ETags of the content of a version (3, 8.3), as a commit names them: json, cbor, its effectiveTree ETags, in hex. */
const eTagsOf = (content, effective = content) => [
    [ 'json', 'sha256', 'hex', sha256(utf8(canonical(content))) ],
    [ 'cbor', 'sha256', 'hex', createHash('sha256').update(cborOf(content)).digest('hex') ],
    ...(content.treeHashAlgorithms ?? [ 'sha256' ]).map(algorithm => [ 'effectiveTree', algorithm, 'hex', effectiveTreeOf(effective, algorithm) ]),
];


// ---- The ETags of a document as text: json:sha256:hex:<digest> -----------------------------------------------------

function etagText(eTag, where) {
    if (!Array.isArray(eTag) || eTag.length !== 4)
        fail(`${where}: no ETag ${JSON.stringify(eTag)}`);
    const [ format, algorithm, encoding, digest ] = eTag;
    const hex = encoding === 'hex' ? digest : encoding === 'base64' ? Buffer.from(digest, 'base64').toString('hex') : fail(`${where}: ETag encoding ${encoding}`);
    return `${format}:${algorithm}:hex:${hex}`;
}


export {
    RAW, parseRaw, numberOf, copyOf, canonicalString, canonical,
    cborHead, cborInteger, cborNumber, cborOf,
    CHILD_PARENTS, childArrays, hashOf, mth, skeletonOf, effectiveTreeOf, eTagsOf, etagText,
};
