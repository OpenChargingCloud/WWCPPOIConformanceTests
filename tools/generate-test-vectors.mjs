#!/usr/bin/env node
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

/*
 * Generates the golden test vectors of WWCP POI 3 (test-vectors/poi-*.json) and the deterministic Chargy price
 * documents (test-vectors/chargy/) from their sources with zero external dependencies (node:crypto alone).
 *
 *   node tools/generate-test-vectors.mjs                      writes test-vectors/poi-*.json and test-vectors/chargy/
 *   node tools/generate-test-vectors.mjs --check              fails when the committed files differ (the CI drift guard)
 *   node tools/generate-test-vectors.mjs --mirror <dir>       also refreshes a vendored copy, e.g. libs/WWCP_POI.TS/tests/vectors
 *   node tools/generate-test-vectors.mjs --check-mirror <dir> verifies a vendored copy byte for byte without writing
 *   node tools/generate-test-vectors.mjs --help               shows usage
 *
 * Never edit the JSON files by hand: edit the modules under tools/lib/ and tools/vectors/, then run this script again.
 */

import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';

import { CHARGY, CHARGY_DIR, OUT, OWN_CHARGY, OWN_CHARGY_DIR, ROOT, RUN, RUN_DIR, fail } from './lib/config.mjs';
import { serialize, walk } from './lib/io.mjs';
import { anchorTheRun } from './lib/poi.mjs';
import { validateOutputs } from './lib/validate.mjs';

import { canonicalVectors }     from './vectors/canonical.mjs';
import { discoveryVectors }     from './vectors/discovery.mjs';
import { encodingVectors }      from './vectors/encodings.mjs';
import { evTalerVectors }       from './vectors/evtaler.mjs';
import { signedHistories }      from './vectors/histories.mjs';
import { historyVectors }       from './vectors/history.mjs';
import { lifecycleVectors }     from './vectors/lifecycle.mjs';
import { qiDigitalVectors }     from './vectors/qidigital.mjs';
import { refusalVectors }       from './vectors/refusals.mjs';
import { specificationVectors } from './vectors/specification.mjs';
import { statusVectors }        from './vectors/status.mjs';
import { tariffVectors }        from './vectors/tariffs.mjs';
import { trustVectors }         from './vectors/trust.mjs';
import { ownChargyFiles, verifierVectors } from './vectors/verifier.mjs';


const USAGE = `Usage: node tools/generate-test-vectors.mjs [options]

Options:
  --check                 Verify anchors, sources, schema, and committed files without writing (CI drift guard).
  --mirror <dir>          Write test-vectors/ and refresh a vendored copy at <dir> (repeatable; incompatible with --check).
  --check-mirror <dir>    Verify a vendored copy at <dir> matches test-vectors/ byte for byte without writing (repeatable).
  -h, --help              Show this help message and exit.
`;

function parseArgs(argv) {

    let checkOnly      = false;
    const mirrors      = [];
    const checkMirrors = [];

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '-h' || arg === '--help') {
            process.stdout.write(USAGE);
            process.exit(0);
        }
        else if (arg === '--check') {
            checkOnly = true;
        }
        else if (arg === '--mirror') {
            const dir = argv[++i];
            if (dir === undefined || dir.startsWith('-'))
                fail('--mirror needs a directory');
            mirrors.push(dir);
        }
        else if (arg === '--check-mirror') {
            const dir = argv[++i];
            if (dir === undefined || dir.startsWith('-'))
                fail('--check-mirror needs a directory');
            checkMirrors.push(dir);
        }
        else {
            fail(`unknown argument '${arg}' (use --help for usage)`);
        }
    }

    if (checkOnly && mirrors.length > 0)
        fail('--check is read-only and cannot be combined with --mirror (use --check-mirror instead)');

    return { checkOnly, mirrors, checkMirrors };

}

function checkDirectoryMirror(sourceDir, targetDir, label) {

    let diffs = 0;

    if (!existsSync(targetDir)) {
        console.error(`${label}: missing directory '${targetDir}'`);
        return 1;
    }

    const ours   = walk(sourceDir).map(file => relative(sourceDir, file).split(sep).join('/')).sort();
    const theirs = walk(targetDir).map(file => relative(targetDir, file).split(sep).join('/')).sort();
    const ourSet = new Set(ours);

    for (const file of ours) {
        const targetFile = join(targetDir, file);
        if (!existsSync(targetFile) || !readFileSync(targetFile).equals(readFileSync(join(sourceDir, file)))) {
            console.error(`${label}/${file}: differs from source`);
            diffs++;
        }
    }

    for (const file of theirs) {
        if (!ourSet.has(file)) {
            console.error(`${label}/${file}: unexpected extra file in mirror`);
            diffs++;
        }
    }

    return diffs;

}


const { checkOnly, mirrors, checkMirrors } = parseArgs(process.argv.slice(2));
const readOnly = checkOnly || checkMirrors.length > 0;

// =====================================================================================================================
//  Generate, anchor, validate
// =====================================================================================================================

const frozen = historyVectors();
anchorTheRun(frozen);

const outputs = {
    'poi-canonical-json.json':  canonicalVectors(),
    'poi-encodings.json':       encodingVectors(),
    'poi-specification.json':   specificationVectors(),
    'poi-trust.json':           trustVectors(),
    'poi-history.json':         frozen,
    'poi-refusals.json':        refusalVectors(),
    'poi-histories.json':       signedHistories(),
    'poi-qidigital.json':       qiDigitalVectors(),
    'poi-verifier.json':        verifierVectors(),
    'poi-evtaler.json':         evTalerVectors(),
    'poi-tariffs.json':         tariffVectors(),
    'poi-status.json':          statusVectors(),
    'poi-discovery.json':       discoveryVectors(),
    'poi-lifecycle.json':       lifecycleVectors(),
};

validateOutputs(outputs);

// The vector files, and the documents made here (chargy/), as text.
const texts = {
    ...Object.fromEntries(Object.entries(outputs).map(([ name, value ]) => [ name, serialize(value) ])),
    ...ownChargyFiles(),
};


// =====================================================================================================================
//  Write, check, mirror
// =====================================================================================================================

let drift = 0;

for (const [ name, text ] of Object.entries(texts)) {

    const path = join(OUT, name);

    if (readOnly) {
        if (!existsSync(path) || readFileSync(path, 'utf8') !== text) {
            console.error(`${name}: differs from what the generator emits - regenerate it (never edit it by hand)`);
            drift++;
        }
        continue;
    }

    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
    console.log(`wrote test-vectors/${name}`);

}

// A document of chargy/ the generator no longer makes is no part of it.
for (const file of existsSync(OWN_CHARGY_DIR) ? walk(OWN_CHARGY_DIR) : []) {
    const name = relative(OUT, file).split(sep).join('/');
    if (texts[name] !== undefined)
        continue;
    if (readOnly) {
        console.error(`${name}: the generator does not make it - regenerate (never add a file by hand)`);
        drift++;
        continue;
    }
    rmSync(file);
    console.log(`removed test-vectors/${name}`);
}

for (const mirror of checkMirrors) {
    const target = resolve(ROOT, mirror);
    for (const name of Object.keys(outputs)) {
        const targetFile = join(target, name);
        if (!existsSync(targetFile) || !readFileSync(targetFile).equals(readFileSync(join(OUT, name)))) {
            console.error(`${mirror}/${name}: differs from test-vectors/${name}`);
            drift++;
        }
    }
    drift += checkDirectoryMirror(RUN_DIR,        join(target, RUN),        `${mirror}/${RUN}`);
    drift += checkDirectoryMirror(CHARGY_DIR,     join(target, CHARGY),     `${mirror}/${CHARGY}`);
    drift += checkDirectoryMirror(OWN_CHARGY_DIR, join(target, OWN_CHARGY), `${mirror}/${OWN_CHARGY}`);
}

if (readOnly) {
    if (drift > 0)
        process.exit(1);
    console.log('test-vectors: the anchors hold, every source still says what the vectors take from it, and the files are what the generator emits');
    process.exit(0);
}

for (const mirror of mirrors) {
    const target = resolve(ROOT, mirror);
    mkdirSync(target, { recursive: true });
    for (const name of Object.keys(outputs))
        cpSync(join(OUT, name), join(target, name));
    for (const [ sourceDir, name ] of [ [ RUN_DIR, RUN ], [ CHARGY_DIR, CHARGY ], [ OWN_CHARGY_DIR, OWN_CHARGY ] ]) {
        rmSync(join(target, name), { recursive: true, force: true });
        cpSync(sourceDir, join(target, name), { recursive: true });
    }
    console.log(`mirrored test-vectors to ${mirror}`);
}
