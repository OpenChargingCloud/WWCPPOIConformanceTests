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

import { canonicalJSON, deterministicCbor, fromBase45, fromBase64, parseJSON, parseJSONBytes, toBase45, toHex } from '../../../libs/WWCP_POI.TS/src/index.ts';

import { canonical, deviates, encodings, expectRefusal, skipReason } from './vectors.ts';


describe('poi-canonical-json.json: canonical JSON and deterministic CBOR', () => {

    for (const vector of canonical.vectors) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id}: ${vector.description}`, () => {

            if (deviates(vector)) {
                // Pinned: the known deviation still holds, an unpaired surrogate ordered or encoded as read, not as
                // U+FFFD (D26, D28): the canonical JSON or the CBOR differs, or it is refused. Once both are as the vector
                // gives them, remove the marker in the generator.
                const holds = (): boolean => {
                    try {
                        const value = parseJSON(vector.input);
                        return canonicalJSON(value) === vector.expected.canonical &&
                               (vector.expected.cborHex === undefined || toHex(deterministicCbor(value)) === vector.expected.cborHex);
                    }
                    catch {
                        return false;
                    }
                };
                expect(holds(), 'The known deviation is gone: remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!').toBe(false);
                return;
            }

            const value = parseJSON(vector.input);

            expect(canonicalJSON(value)).toBe(vector.expected.canonical);

            if (vector.expected.cborHex !== undefined)
                expect(toHex(deterministicCbor(value))).toBe(vector.expected.cborHex);

        });
    }

    for (const vector of canonical.invalidUTF8Inputs) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expectedError}): ${vector.description}`, () => {

            const bytes = Uint8Array.from(Buffer.from(vector.inputHex, 'hex'));

            if (deviates(vector)) {
                expect(() => parseJSONBytes(bytes)).not.toThrow();
                return;
            }

            // Read as bytes, as a body is read: refused, before any JSON is read of them (RFC 8259, 8.1).
            expectRefusal(() => parseJSONBytes(bytes), vector);

        });
    }

    for (const vector of canonical.invalidInputs) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expectedError}): ${vector.description}`, () => {

            if (deviates(vector)) {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                expect(() => parseJSON(vector.input)).not.toThrow();
                return;
            }

            // Refused for what the vector is about, in its words: a number no decimal holds, a property named twice and
            // what RFC 8259 does not call JSON, which both implementations word alike since WWCP_POI 731f02d.
            expectRefusal(() => parseJSON(vector.input), vector);

        });
    }

});


describe('poi-encodings.json: Base64 and Base45', () => {

    for (const vector of encodings.base64)
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id}: ${vector.description}`, () => { expect(toHex(fromBase64(vector.text))).toBe(vector.hex); });

    for (const vector of encodings.base64Invalid)
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id}: ${vector.description}`, () => { expect(() => fromBase64(vector.text)).toThrow(); });

    for (const vector of encodings.base45)
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id}: ${vector.description}`, () => {
            expect(toHex(fromBase45(vector.text))).toBe(vector.hex);
            expect(toBase45(Uint8Array.from(Buffer.from(vector.hex, 'hex')))).toBe(vector.text);
        });

    for (const vector of encodings.base45Invalid)
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id}: ${vector.description}`, () => { expect(() => fromBase45(vector.text)).toThrow(); });

});
