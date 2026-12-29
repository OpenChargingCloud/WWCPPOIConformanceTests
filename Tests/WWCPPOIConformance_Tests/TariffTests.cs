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

#region Usings

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-tariffs.json: deterministic charging session cost calculation (SPECIFICATION.md, section 14.8,
    /// "wwcp-poi-tariff-calculation/v1") over effective POI charging tariffs, price statement overrides and charging tariff
    /// offers.
    /// </summary>
    [TestFixture]
    public class TariffTests
    {

        public static IEnumerable<TestCaseData> Vectors()  => VectorFiles.Cases(VectorFiles.Tariffs, "vectors");


        [Test]
        public void VectorsAreLoaded()

            => Assert.That(Vectors().Count(), Is.GreaterThanOrEqualTo(80));


        [TestCaseSource(nameof(Vectors))]
        public void Deterministic_session_cost_calculation(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var text        = (String Name) => Vector[Name]!.Value<String>()!;
            var requestJSON = (JObject) POIJSON.Read(text("request"));
            var accepted    = text("expected") == "accepted";
            var taken       = false;
            ChargingSessionCost? cost;
            String?              error;

            try
            {
                taken = ChargingSessionCost.TryCalculate(requestJSON, out cost, out error);
            }
            catch (Exception exception) when (VectorFiles.Deviates(Vector))
            {
                // Neither taken nor refused: a deviation as well.
                TestContext.Out.WriteLine($"Thrown: {exception.Message}");
                return;
            }

            if (VectorFiles.Deviates(Vector))
            {
                // Of a session to be calculated, another cost is a deviation as well as none.
                var asExpected = accepted
                                     ? taken && CanonicalJSON.Serialize(Normalize(cost!)) == CanonicalJSON.Serialize((JObject) Vector["result"]!)
                                     : !taken;

                Assert.That(asExpected, Is.False, () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            if (!accepted)
            {
                var controlJSON = (JObject) POIJSON.Read(text("control"));
                Assert.That(ChargingSessionCost.TryCalculate(controlJSON, out _, out var controlError),
                            Is.True,
                            () => $"{Vector["id"]}: its control must be accepted, got: {controlError}");

                Assert.That(taken, Is.False, () => $"{text("description")} ({text("basis")}): taken instead of refused");

                VectorFiles.AssertReason(Vector, error);

                TestContext.Out.WriteLine($"Refused: {error}");
                return;
            }

            Assert.That(taken, Is.True, () => $"{text("description")} ({text("basis")}): {error}");

            var actual   = Normalize(cost!);
            var expected = (JObject) Vector["result"]!;

            Assert.That(CanonicalJSON.Serialize(actual),
                        Is.EqualTo(CanonicalJSON.Serialize(expected)),
                        () => $"{Vector["id"]}: normalized session cost differs");

            TestContext.Out.WriteLine($"Calculated {cost!.Currency} {EVTalerAmounts.Write(cost.TotalIncludingVAT ?? cost.TotalExcludingVAT, cost.Currency)}.");

        }


        private static JObject Normalize(ChargingSessionCost Cost)
        {

            var result = new JObject {
                ["currency"]                    = Cost.Currency,
                ["totalEnergyKWh"]              = EVTalerAmounts.WriteDecimal(Cost.TotalEnergyKWh),
                ["chargingDurationSeconds"]     = EVTalerAmounts.WriteDecimal(Cost.ChargingDurationSeconds),
                ["parkingDurationSeconds"]      = EVTalerAmounts.WriteDecimal(Cost.ParkingDurationSeconds),
                ["reservationDurationSeconds"]  = EVTalerAmounts.WriteDecimal(Cost.ReservationDurationSeconds),
                ["subtotalExcludingVAT"]        = EVTalerAmounts.WriteDecimal(Cost.SubtotalExcludingVAT)
            };

            if (Cost.SubtotalIncludingVAT.HasValue)
                result["subtotalIncludingVAT"] = EVTalerAmounts.WriteDecimal(Cost.SubtotalIncludingVAT.Value);

            result["minPriceApplied"]   = Cost.MinPriceApplied;
            result["maxPriceApplied"]   = Cost.MaxPriceApplied;
            result["totalExcludingVAT"] = EVTalerAmounts.Write(Cost.TotalExcludingVAT, Cost.Currency);

            if (Cost.TotalIncludingVAT.HasValue && Cost.TotalVAT.HasValue)
            {
                result["totalIncludingVAT"] = EVTalerAmounts.Write(Cost.TotalIncludingVAT.Value, Cost.Currency);
                result["totalVAT"]          = EVTalerAmounts.Write(Cost.TotalVAT.Value,          Cost.Currency);
            }

            result["lines"] = new JArray(Cost.Lines.Select(line => {
                var item = new JObject {
                    ["source"]         = line.Source,
                    ["elementIndex"]   = line.ElementIndex,
                    ["dimension"]      = line.Dimension.ToString(),
                    ["rawQuantity"]    = EVTalerAmounts.WriteDecimal(line.RawQuantity),
                    ["billedQuantity"] = EVTalerAmounts.WriteDecimal(line.BilledQuantity)
                };
                if (line.StepSize.HasValue)
                    item["stepSize"] = EVTalerAmounts.WriteDecimal(line.StepSize.Value);
                item["unitPrice"] = EVTalerAmounts.WriteDecimal(line.UnitPrice);
                if (line.VATPercent.HasValue)
                    item["vatPercent"] = EVTalerAmounts.WriteDecimal(line.VATPercent.Value);
                item["netAmount"] = EVTalerAmounts.WriteDecimal(line.NetAmount);
                if (line.GrossAmount.HasValue)
                    item["grossAmount"] = EVTalerAmounts.WriteDecimal(line.GrossAmount.Value);
                return item;
            }));

            return result;

        }

    }

}
