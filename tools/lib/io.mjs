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

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { EV_TALER_DOC, ROOT, RUN_DIR, fail } from './config.mjs';
import { parseRaw } from './encoding.mjs';


const sourceCache = new Map();

/** Reads a source file from the repository once, normalized to LF. */
export const source = (file) => {
    let text = sourceCache.get(file);
    if (text === undefined) {
        const path = join(ROOT, file);
        if (!existsSync(path))
            fail(`the source ${file} is missing - run 'git submodule update --init' first`);
        text = readFileSync(path, 'utf8').replaceAll('\r\n', '\n');
        sourceCache.set(file, text);
    }
    return text;
};

/** The drift guard: every value a vector takes from a source must still be written there, as it is. */
export function quoted(file, text, what) {
    if (!source(file).includes(text))
        fail(`${file} no longer says ${what}: ${text.length > 120 ? text.slice(0, 117) + '...' : text}`);
    return text;
}

/** The EV Taler merchant of the example of ChargingStationOperator.md, as it gives it (sections 6 and 7). */
export const evTalerOfTheExample = () =>
    JSON.parse(`{${source(EV_TALER_DOC).match(/```json\n("evTaler": \{[\s\S]*?\n\})\n```/)?.[1] ?? fail(`${EV_TALER_DOC} no longer gives an example of an EV Taler merchant`)}}`).evTaler;

function walk(directory) {
    return readdirSync(directory, { withFileTypes: true })
               .flatMap(entry => entry.isDirectory() ? walk(join(directory, entry.name)) : [ join(directory, entry.name) ])
               .sort();
}

const runFile  = (path) => relative(RUN_DIR, path).split(sep).join('/');
const readRun  = (file) => readFileSync(join(RUN_DIR, file), 'utf8');
const jsonRun  = (file) => JSON.parse(readRun(file));
const rawRun   = (file) => parseRaw(readRun(file));

/** A JSON pointer (RFC 6901) into a document, for the patches below to be checked before they are written. */
function at(document, pointer) {
    let value = document;
    for (const token of pointer.split('/').slice(1).map(token => token.replaceAll('~1', '/').replaceAll('~0', '~'))) {
        if (value === null || typeof value !== 'object' || !(token in value))
            fail(`the pointer ${pointer} names nothing`);
        value = value[token];
    }
    return value;
}

/** A copy of a document with a JSON patch (RFC 6902: add, replace, remove) applied, as the harnesses apply it. */
function applyPatch(document, patch, where) {
    const copy = structuredClone(document);
    for (const { op, path, value } of patch) {
        const tokens  = path.split('/').slice(1).map(token => token.replaceAll('~1', '/').replaceAll('~0', '~'));
        const parent  = at(copy, tokens.slice(0, -1).map(token => '/' + token.replaceAll('~', '~0').replaceAll('/', '~1')).join(''));
        const last    = tokens.at(-1);
        if (op !== 'add' && !(last in parent))
            fail(`${where}${path}: the patch ${op}s nothing`);
        if (op === 'replace' && JSON.stringify(parent[last]) === JSON.stringify(value))
            fail(`${where}${path}: the patch changes nothing`);
        if (Array.isArray(parent)) {
            const index = last === '-' ? parent.length : Number(last);
            if      (op === 'remove') parent.splice(index, 1);
            else if (op === 'add')    parent.splice(index, 0, structuredClone(value));
            else                      parent[index] = structuredClone(value);
        }
        else if (op === 'remove') delete parent[last];
        else                      parent[last] = structuredClone(value);
    }
    return copy;
}

// ---- Vector files -------------------------------------------------------------------------------------------------

/** One vector file: a header saying what it is, then its vectors. */
const vectorFile = (specification, description, body) => ({ specification, description, ...body });

/** JSON as this repository writes it: two spaces, LF, a final newline. */
const serialize = (value) => JSON.stringify(value, null, 2) + '\n';

function ids(vectors, file) {
    const seen = new Set();
    for (const vector of vectors) {
        if (typeof vector.id !== 'string' || seen.has(vector.id))
            fail(`${file}: the vector id ${vector.id} is missing or used twice`);
        seen.add(vector.id);
    }
    return vectors;
}

export {
    walk, runFile, readRun, jsonRun, rawRun,
    at, applyPatch,
    vectorFile, serialize, ids,
};
