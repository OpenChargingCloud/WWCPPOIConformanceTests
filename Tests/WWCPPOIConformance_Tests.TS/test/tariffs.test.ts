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

import { calculateChargingSessionCostFromJSON, parseJSON, writeAmount, writeDecimal, type ChargingSessionCost, type JSONObject } from '../../../libs/WWCP_POI.TS/src/index.ts';

import { deviates, expectRefusal, skipReason, tariffs } from './vectors.ts';


function normalizeCost(cost: ChargingSessionCost): JSONObject {
    return {
        currency:                   cost.currency,
        totalEnergyKWh:             writeDecimal(cost.totalEnergyKWh),
        chargingDurationSeconds:    writeDecimal(cost.chargingDurationSeconds),
        parkingDurationSeconds:     writeDecimal(cost.parkingDurationSeconds),
        reservationDurationSeconds: writeDecimal(cost.reservationDurationSeconds),
        subtotalExcludingVAT:       writeDecimal(cost.subtotalExcludingVAT),
        ...(cost.subtotalIncludingVAT === undefined ? {} : { subtotalIncludingVAT: writeDecimal(cost.subtotalIncludingVAT) }),
        minPriceApplied:            cost.minPriceApplied,
        maxPriceApplied:            cost.maxPriceApplied,
        totalExcludingVAT:          writeAmount(cost.totalExcludingVAT, cost.currency),
        ...(cost.totalIncludingVAT === undefined || cost.totalVAT === undefined ? {} : {
            totalIncludingVAT: writeAmount(cost.totalIncludingVAT, cost.currency),
            totalVAT:          writeAmount(cost.totalVAT,          cost.currency),
        }),
        lines: cost.lines.map(line => ({
            source:         line.source,
            elementIndex:   line.elementIndex,
            dimension:      line.dimension,
            rawQuantity:    writeDecimal(line.rawQuantity),
            billedQuantity: writeDecimal(line.billedQuantity),
            ...(line.stepSize    === undefined ? {} : { stepSize:    writeDecimal(line.stepSize) }),
            unitPrice:      writeDecimal(line.unitPrice),
            ...(line.vatPercent  === undefined ? {} : { vatPercent:  writeDecimal(line.vatPercent) }),
            netAmount:      writeDecimal(line.netAmount),
            ...(line.grossAmount === undefined ? {} : { grossAmount: writeDecimal(line.grossAmount) }),
        })),
    };
}


describe('poi-tariffs.json: deterministic session cost calculation (14.8, wwcp-poi-tariff-calculation/v1)', () => {

    for (const vector of tariffs.vectors) {
        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            const run = (): ChargingSessionCost => calculateChargingSessionCostFromJSON(parseJSON(vector.request));

            if (deviates(vector)) {
                if (vector.expected === 'refused') {
                    run();
                    return;
                }
                // Another cost is a deviation as well as none.
                let cost: ChargingSessionCost;
                try {
                    cost = run();
                } catch {
                    return;
                }
                expect(normalizeCost(cost), 'The known deviation is gone: remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!').not.toEqual(vector.result);
                return;
            }

            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                calculateChargingSessionCostFromJSON(parseJSON(vector.control ?? '{}'));
                expectRefusal(run, vector);
                return;
            }

            expect(normalizeCost(run())).toEqual(vector.result);

        });
    }

});
