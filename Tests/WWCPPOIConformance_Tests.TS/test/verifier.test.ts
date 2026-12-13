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

import { describe, expect, it } from 'vitest';

import { results, verifier, type VerifierCase, type VerifierVector } from './verifier.ts';
import { deviates, expectRefusal, skipReason } from './vectors.ts';


type CachedOutcome = { readonly ok: true } | { readonly ok: false, readonly error: unknown };

/** Identical verifier controls are verified once and memoized across all refusal vectors sharing them. */
const controlOutcomes = new Map<string, CachedOutcome>();

function checkControlOnce(kind: VerifierVector['kind'], control: VerifierCase): void {
    const key = JSON.stringify([ kind, control ]);
    let outcome = controlOutcomes.get(key);
    if (outcome === undefined) {
        try {
            results(kind, control);
            outcome = { ok: true };
        }
        catch (error) {
            outcome = { ok: false, error };
        }
        controlOutcomes.set(key, outcome);
    }
    if (!outcome.ok)
        throw outcome.error;
}


describe('poi-verifier.json: the verifier extensions of WWCP_POI.TS 0.2.0, of the fixtures of ChargyWebApp', () => {

    for (const vector of verifier.vectors) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            if (vector.expected === 'accepted') {

                if (deviates(vector)) {
                    // Pinned: the known deviation still holds - another result, or refused. Once it gives the result,
                    // remove the marker in the generator.
                    let given: unknown;
                    try {
                        given = results(vector.kind, vector);
                    }
                    catch {
                        return;
                    }
                    expect(given, 'The known deviation is gone: remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs').not.toEqual(vector.result);
                    return;
                }

                expect(results(vector.kind, vector)).toEqual(vector.result);
                return;

            }

            if (vector.control === undefined)
                throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the same check, of what the vector is about given otherwise, taken.
            checkControlOnce(vector.kind, vector.control);

            if (deviates(vector)) {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                results(vector.kind, vector);
                return;
            }

            // Refused for what the vector is about, where it names it.
            expectRefusal(() => results(vector.kind, vector), vector);

        });

    }

});
