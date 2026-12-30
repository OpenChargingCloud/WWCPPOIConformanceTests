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

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';


export const ROOT         = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const OUT          = join(ROOT, 'test-vectors');
export const RUN          = 'csharp-9634070';
export const RUN_DIR      = join(OUT, 'runs', RUN);

export const CHARGY       = 'chargy-fc513cd';
export const CHARGY_DIR   = join(OUT, 'runs', CHARGY);
export const OWN_CHARGY   = 'chargy';
export const OWN_CHARGY_DIR = join(OUT, OWN_CHARGY);

/** A point in time while the key statements, the keys and the attestations of the frozen run are valid. */
export const AT           = '2026-12-20T20:12:45.000Z';

export const STYX_README  = 'libs/Styx/Styx/Illias/JSON/README.md';
export const STYX_TESTS   = 'libs/Styx/StyxTests/Illias/JSON/CanonicalEncodingVectorsTests.cs';
export const SPEC         = 'libs/WWCP_POI/SPECIFICATION.md';
export const EV_TALER_DOC = 'libs/WWCP_POI/docs/ChargingStationOperator.md';

/** How the two implementations under test are named in `knownDeviations`, `notApplicable` and `requires`. */
export const CSHARP       = 'wwcp-poi3';
export const TYPESCRIPT   = 'wwcp-poi.ts';

export const CONTEXT      = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/';

export const CONTEXTS = {
    changeSet:            CONTEXT + 'changeSet/v3',
    commit:               CONTEXT + 'commit/v3',
    commitSignature:      CONTEXT + 'commitSignature/v1',
    commitSignatureV2:    CONTEXT + 'commitSignature/v2',
    checkpoint:           CONTEXT + 'checkpoint/v1',
    checkpointSignature:  CONTEXT + 'checkpointSignature/v1',
    keyStatement:         CONTEXT + 'keyStatement/v3',
    certificate:          CONTEXT + 'signingKeyCertificate/v2',
    priceStatement:       CONTEXT + 'priceStatement/v1',
    statusStatement:      CONTEXT + 'statusStatement/v1',
    attestation:          CONTEXT + 'attestation/v1',
};

/**
 * The known deviations, by the anchor of their section in docs/implementation-deviations.md. A vector naming one is
 * held, for the implementation that deviates, to its deviation: the day it is fixed, that harness turns red, and the
 * marker is removed here.
 */
export const DEVIATIONS = {
    'trust-anchor-quorum-null':              { implementations: [ TYPESCRIPT ], anchor: 'd66-trust-anchor-quorum-null' },
    'trust-anchor-name-no-text':             { implementations: [ CSHARP ],     anchor: 'd67-trust-anchor-name-no-text' },
    'trust-anchor-cbor-not-deterministic':   { implementations: [ CSHARP ],     anchor: 'd68-trust-anchor-cbor-not-deterministic' },
    'trust-anchor-network-as-written':       { implementations: [ CSHARP ],     anchor: 'd69-trust-anchor-network-as-written' },
    'trust-anchor-broken-escape':            { implementations: [ CSHARP, TYPESCRIPT ], anchor: 'd70-trust-anchor-broken-escape' },
    'absence-empty-complete-array':          { implementations: [ TYPESCRIPT ], anchor: 'd71-absence-empty-complete-array' },
    'absence-path-out-of-order':             { implementations: [ TYPESCRIPT ], anchor: 'd72-absence-path-out-of-order' },
    'absence-path-below-absent-ancestor':    { implementations: [ CSHARP ],     anchor: 'd73-absence-path-below-absent-ancestor' },
    'absence-network-id-number':             { implementations: [ CSHARP ],     anchor: 'd74-absence-network-id-number' },
    'archive-hash-algorithm-default':        { implementations: [ TYPESCRIPT ], anchor: 'd75-archive-hash-algorithm-default' },
    'archive-hash-algorithm-default-of-the-commit': { implementations: [ CSHARP, TYPESCRIPT ], anchor: 'd75-archive-hash-algorithm-default' },
    'archive-hash-algorithm-null':           { implementations: [ CSHARP ],     anchor: 'd75-archive-hash-algorithm-default' },
    'archive-empty-statement-batches':       { implementations: [ TYPESCRIPT ], anchor: 'd76-archive-empty-statement-batches' },
    'archive-info-as-written':               { implementations: [ CSHARP ],     anchor: 'd77-archive-info-as-written' },
    'archive-redacted-commit-context':       { implementations: [ CSHARP ],     anchor: 'd78-archive-redacted-commit-context' },
    'archive-other-elements':                { implementations: [ CSHARP ],     anchor: 'd79-archive-other-elements' },
    'archive-batch-without-checkpoint':      { implementations: [ CSHARP ],     anchor: 'd79-archive-other-elements' },
    'archive-texts-of-another-type':         { implementations: [ CSHARP ],     anchor: 'd80-archive-texts-of-another-type' },
    'archive-checkpoint-twice':              { implementations: [ CSHARP ],     anchor: 'd81-archive-checkpoint-twice' },
    'archive-redaction-below':               { implementations: [ CSHARP, TYPESCRIPT ], anchor: 'd82-archive-redaction-below' },
    'archive-redaction-again':               { implementations: [ CSHARP, TYPESCRIPT ], anchor: 'd83-archive-redaction-again' },
    'trust-anchor-broken-escape-of-a-key':   { implementations: [ TYPESCRIPT ], anchor: 'd70-trust-anchor-broken-escape' },
};

export function fail(message) {
    console.error(`generate-test-vectors: ${message}`);
    process.exit(1);
}

export const deviation = (name) => {
    const { implementations, anchor: sectionAnchor } = DEVIATIONS[name] ?? fail(`no deviation ${name}`);
    return { knownDeviations: implementations, deviation: `docs/implementation-deviations.md#${sectionAnchor}` };
};

/** An object without the given properties. */
export const without = (object, ...properties) => Object.fromEntries(Object.entries(object).filter(([ property ]) => !properties.includes(property)));

export function anchor(what, actual, expected) {
    if (actual !== expected)
        fail(`anchor mismatch, ${what}: calculated ${actual}, the source says ${expected}`);
}
