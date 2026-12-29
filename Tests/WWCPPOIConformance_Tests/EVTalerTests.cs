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

using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-evtaler.json: EV Taler (concepts/EVTaler.md of WWCP_POI, sections 5 to 9 and open point 3) - amounts (rates,
    /// step, session), taler://pay URIs, steps (extra.wwcp), OCMF signed meter values, contract terms (step 1 and chained
    /// step 2), and ML-DSA-65 signed settlement statements.
    /// </summary>
    [TestFixture]
    public class EVTalerTests
    {

        public static IEnumerable<TestCaseData> Vectors()            => VectorFiles.Cases(VectorFiles.EVTaler, "vectors");
        public static IEnumerable<TestCaseData> PayURIs()            => VectorFiles.Cases(VectorFiles.EVTaler, "payURIs");
        public static IEnumerable<TestCaseData> Steps()              => VectorFiles.Cases(VectorFiles.EVTaler, "steps");
        public static IEnumerable<TestCaseData> SignedMeterValues()  => VectorFiles.Cases(VectorFiles.EVTaler, "signedMeterValues");
        public static IEnumerable<TestCaseData> ContractTerms()      => VectorFiles.Cases(VectorFiles.EVTaler, "contractTerms");
        public static IEnumerable<TestCaseData> Settlements()        => VectorFiles.Cases(VectorFiles.EVTaler, "settlements");


        [Test]
        public void VectorsAreLoaded()
        {
            using (Assert.EnterMultipleScope())
            {
                Assert.That(Vectors().Count(),            Is.GreaterThanOrEqualTo(50));
                Assert.That(PayURIs().Count(),            Is.GreaterThanOrEqualTo(10));
                Assert.That(Steps().Count(),              Is.GreaterThanOrEqualTo(10));
                Assert.That(SignedMeterValues().Count(),  Is.GreaterThanOrEqualTo(6));
                Assert.That(ContractTerms().Count(),      Is.GreaterThanOrEqualTo(10));
                Assert.That(Settlements().Count(),        Is.GreaterThanOrEqualTo(8));
            }
        }


        /// <summary>
        /// The rates of the charging tariff of a vector, priced by its own elements, or why it has none.
        /// </summary>
        private static EVTalerRates? RatesOf(JObject Vector, out String? Reason)
        {

            // Read as POI reads JSON: the tariff is given as text, for the text of its numbers matters.
            var tariff    = (JObject) POIJSON.Read(Vector["tariff"]!.Value<String>()!);
            var elements  = tariff["elements"] is JArray array
                                ? array.Cast<JObject>().ToArray()
                                : [];

            return EVTalerRates.TryOf(Vector["currency"]!.Value<String>()!, tariff, elements, out var rates, out Reason)
                       ? rates
                       : null;

        }

        private static EVTalerRates PricedBy(JObject Vector)
            => RatesOf(Vector, out var reason)
                   ?? throw new InvalidOperationException($"The charging tariff of the vector has no rates: {reason}");

        private static String? Written(Decimal? Value)
            => Value.HasValue
                   ? EVTalerAmounts.WriteDecimal(Value.Value)
                   : null;


        [Test, TestCaseSource(nameof(Vectors))]
        public void Amount(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var currency  = Vector["currency"]!.Value<String>()!;
            var expected  = Vector["expected"]!.Value<String>()!;
            var deviates  = VectorFiles.Deviates(Vector);

            if (expected is not "priced" and not "notPriced")
                Assert.Fail($"A vector expecting '{expected}' is not known to this harness: the vector files are newer than the harness!");

            switch (Vector["check"]!.Value<String>())
            {

                case "rates": {

                    var rates = RatesOf(Vector, out var reason);

                    if (expected == "notPriced")
                    {
                        if (deviates) { Assert.That(rates, Is.Not.Null, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                        Assert.That(rates,  Is.Null, "The charging tariff has rates");
                        Assert.That(reason, Is.EqualTo(Vector["reason"]!.Value<String>()));
                        return;
                    }

                    Assert.That(rates, Is.Not.Null, reason);

                    var given = new JObject();

                    void Add(String Name, Decimal? Value)
                    {
                        if (Written(Value) is String text)
                            given.Add(Name, text);
                    }

                    Add("energyPerKWh",     rates!.EnergyPerKWh);
                    Add("energyStepWh",     rates. EnergyStepWh);
                    Add("timePerHour",      rates. TimePerHour);
                    Add("timeStepSeconds",  rates. TimeStepSeconds);
                    Add("flatFee",          rates. FlatFee);

                    Assert.That(rates.Currency, Is.EqualTo(currency));

                    if (deviates) { Assert.That(JToken.DeepEquals(given, Vector["rates"]), Is.False, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

                    Assert.That(JToken.DeepEquals(given, Vector["rates"]), Is.True, $"The rates are {given.ToString(Newtonsoft.Json.Formatting.None)}");
                    return;

                }

                case "step": {

                    if (!EVTalerCovers.TryParse(Vector["covers"], out var covers, out var coversError))
                        throw new InvalidOperationException($"What the step of the vector covers does not read: {coversError}");

                    var priced = PricedBy(Vector).TryGetStepPrice(covers, out var price, out var error);

                    if (expected == "notPriced")
                    {
                        if (deviates) { Assert.That(priced, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                        Assert.That(priced, Is.False, $"The step costs {EVTalerAmounts.Write(price, currency)}");
                        Assert.That(error,  Is.EqualTo(Vector["reason"]!.Value<String>()));
                        return;
                    }

                    Assert.That(priced, Is.True, error);

                    if (deviates) { Assert.That(EVTalerAmounts.Write(price, currency), Is.Not.EqualTo(Vector["price"]!.Value<String>()), "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

                    Assert.That(EVTalerAmounts.Write(price, currency), Is.EqualTo(Vector["price"]!.Value<String>()));
                    return;

                }

                case "session": {

                    var energy    = Decimal.Parse(Vector["energy"]!.Value<String>()!, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture);
                    var duration  = TimeSpan.FromTicks(Vector["durationMs"]!.Value<Int64>() * TimeSpan.TicksPerMillisecond);
                    var priced    = PricedBy(Vector).TryGetSessionPrice(energy, duration, out var amount, out var error);

                    if (expected == "notPriced")
                    {
                        if (deviates) { Assert.That(priced, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                        Assert.That(priced, Is.False, $"The session costs {EVTalerAmounts.Write(amount, currency)}");
                        Assert.That(error,  Is.EqualTo(Vector["reason"]!.Value<String>()));
                        return;
                    }

                    Assert.That(priced, Is.True, error);

                    var price     = EVTalerAmounts.Write(amount, currency);

                    if (deviates) { Assert.That(price, Is.Not.EqualTo(Vector["price"]!.Value<String>()), "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

                    Assert.That(price, Is.EqualTo(Vector["price"]!.Value<String>()));
                    return;

                }

                default:
                    Assert.Fail($"A check '{Vector["check"]}' is not known to this harness: the vector files are newer than the harness!");
                    return;

            }

        }


        #region Helpers for EV Taler documents (payURIs, steps, signedMeterValues, contractTerms, settlements)

        /// <summary>The reason of the vector is the whole message, or, ending with a colon, its beginning.</summary>
        private static void AssertRefusalReason(String? Actual, JObject Vector)
        {

            VectorFiles.AssertReason(Vector, Actual);

            var expected = VectorFiles.ReasonOf(Vector)!;

            if (expected.EndsWith(':'))
                Assert.That(Actual, Does.StartWith(expected));
            else
                Assert.That(Actual, Is.EqualTo(expected));

        }

        private static EVTalerMerchant MerchantOf(String BaseURL)
        {

            var json = new JObject {
                ["@context"]          = "https://open.charging.cloud/contexts/wwcp/roamingNetwork/evTalerMerchant/v1",
                ["merchantBaseURL"]   = BaseURL,
                ["merchantPublicKey"] = "ESMBKNR5CMZPAYH9AD0QNKCPYSJSE0EN5MH4FMPKN683R63HMD3G",
                ["exchanges"]         = new JArray {
                    new JObject {
                        ["@context"]        = "https://open.charging.cloud/contexts/wwcp/roamingNetwork/evTalerExchange/v1",
                        ["masterPublicKey"] = "F80MFRG8HVH6R9CQ47KRFQSJP3T6DBJ4K1D9B703RJY3Z39TBMJ0",
                        ["baseURL"]         = "https://exchange.demo.taler.net/",
                        ["currency"]        = "EUR",
                        ["name"]            = new JObject { ["en"] = "Demo" }
                    }
                }
            };

            return EVTalerMerchant.TryParse(json, out var merchant, out var error)
                       ? merchant
                       : throw new InvalidOperationException($"Cannot build EV Taler merchant '{BaseURL}': {error}");

        }

        private static readonly ConcurrentDictionary<String, (VerifiedChargingStation Station, RoamingNetworkPriceStatement[] PriceStatements, JObject Evidence)>
            evidenceCache = new(StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<String, IReadOnlyList<EVTalerVerifiedStep>>
            stepsCache    = new(StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<String, String?>
            controlErrors = new(StringComparer.Ordinal);

        private static String EvidenceKeyOf(JObject Vector)
            => $"{Vector["evidenceFile"]}\0{Vector["trustAnchor"]}\0{Vector["at"]}\0{Vector["evseId"]}";

        private static (VerifiedChargingStation Station, RoamingNetworkPriceStatement[] PriceStatements, JObject Evidence) EvidenceOf(JObject Vector)

            => evidenceCache.GetOrAdd(EvidenceKeyOf(Vector), _ => {

                var evidence     = (JObject) VectorFiles.RunDocument(Vector["evidenceFile"]!.Value<String>()!);
                var trustAnchor  = HistoryTests.TrustAnchor(Vector["trustAnchor"]!.Value<String>()!);
                var evseId       = Vector["evseId"]!.Value<String>()!;
                var at           = HistoryTests.Time(Vector["at"]!.Value<String>()!);

                if (!RoamingNetworkProof.TryParse((JObject) evidence["stationProof"]!, out var proof, out var proofError))
                    throw new InvalidOperationException($"The station proof of the evidence does not read: {proofError}");

                if (!VerifiedChargingStation.TryVerify(trustAnchor, proof, out var station, out var stationError, EVSEId: evseId, At: at))
                    throw new InvalidOperationException($"The station proof of the evidence does not verify: {stationError}");

                var priceStatements = ((JArray) evidence["priceStatements"]!)
                                          .Cast<JObject>()
                                          .Select(json => RoamingNetworkPriceStatement.TryParse(json, out var ps, out var psError)
                                                              ? ps
                                                              : throw new InvalidOperationException($"A price statement of the evidence does not read: {psError}"))
                                          .ToArray();

                return (station, priceStatements, evidence);

            });

        private static IReadOnlyList<EVTalerVerifiedStep> VerifyFixtureSteps(String                          EvidenceKey,
                                                                             VerifiedChargingStation         Station,
                                                                             RoamingNetworkPriceStatement[]  PriceStatements,
                                                                             JObject                         Evidence,
                                                                             Int32                           Count)

            => stepsCache.GetOrAdd($"{EvidenceKey}\0{Count}", _ => {

                var result = new List<EVTalerVerifiedStep>(Count);
                var list   = (JArray) Evidence["contractTerms"]!;

                for (var i = 0; i < Count; i++)
                {
                    if (!EVTalerContractTerms.TryParse(list[i], out var terms, out var parseError))
                        throw new InvalidOperationException($"Fixture step {i + 1} does not read: {parseError}");

                    var previous = i == 0 ? null : result[i - 1];

                    if (!terms.TryVerify(Station, PriceStatements, previous, VerifyOCMF, out var verified, out var verifyError))
                        throw new InvalidOperationException($"Fixture step {i + 1} does not verify: {verifyError}");

                    result.Add(verified);
                }

                return result;

            });

        private static void AssertControlOnce(String Key, Func<String?> Check, String FailurePrefix)
        {
            var controlError = controlErrors.GetOrAdd(Key, _ => Check());
            Assert.That(controlError, Is.Null, () => $"{FailurePrefix}: {controlError}");
        }

        private static Boolean VerifyOCMF(EVTalerSignedMeterValue                        Value,
                                          MeasurementPublicKey                           Key,
                                          [NotNullWhen(true)]  out EVTalerMeterReading?  Reading,
                                          [NotNullWhen(false)] out String?               ErrorResponse)
        {

            Reading = null;

            if (Value.EncodingMethod != "OCMF")
            {
                ErrorResponse = $"Unsupported encoding method '{Value.EncodingMethod}'!";
                return false;
            }

            try
            {

                var text   = Encoding.UTF8.GetString(Convert.FromBase64String(Value.SignedMeterData));
                var parts  = text.Split('|');

                if (parts.Length != 3 || parts[0] != "OCMF")
                {
                    ErrorResponse = "Malformed OCMF frame!";
                    return false;
                }

                var sig  = (JObject) POIJSON.Read(parts[2]);
                var sd   = sig["SD"]?.Value<String>();

                if (String.IsNullOrEmpty(sd))
                {
                    ErrorResponse = "Missing OCMF signature!";
                    return false;
                }

                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(Key.Key.AsSpan(), out _);

                if (!ecdsa.VerifyData(Encoding.UTF8.GetBytes(parts[1]),
                                      Convert.FromHexString(sd),
                                      HashAlgorithmName.SHA256,
                                      DSASignatureFormat.Rfc3279DerSequence))
                {
                    ErrorResponse = "Invalid OCMF signature!";
                    return false;
                }

                var payload  = (JObject) POIJSON.Read(parts[1]);
                var serial   = payload["MS"]!.Value<String>()!;
                var rd       = (JObject) ((JArray) payload["RD"]!)[0];
                var tmRaw    = rd["TM"]!.Value<String>()!;
                var tmIso    = tmRaw.Split(' ')[0].Replace(',', '.').Replace("+0000", "Z");
                var energy   = rd["RV"]!.Value<Decimal>();

                Reading        = new EVTalerMeterReading(serial,
                                                         DateTimeOffset.Parse(tmIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                                                         energy);
                ErrorResponse  = null;
                return true;

            }
            catch (Exception e)
            {
                ErrorResponse = e.Message;
                return false;
            }

        }

        #endregion


        [Test, TestCaseSource(nameof(PayURIs))]
        public void PayURI(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var uri       = Vector["uri"]!.Value<String>()!;
            var expected  = Vector["expected"]!.Value<String>()!;
            var deviates  = VectorFiles.Deviates(Vector);

            if (expected is not "accepted" and not "refused")
                Assert.Fail($"A vector expecting '{expected}' is not known to this harness: the vector files are newer than the harness!");

            var ok = EVTalerPayURI.TryParse(uri, out var payURI, out var error);

            if (ok && Vector["merchantBaseURL"]?.Value<String>() is String merchantBaseURL)
                ok = payURI!.TryVerify(MerchantOf(merchantBaseURL), out error);

            if (expected == "refused")
            {
                if (deviates) { Assert.That(ok, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                Assert.That(ok, Is.False, $"The taler://pay URI '{uri}' was accepted");
                AssertRefusalReason(error, Vector);
                return;
            }

            if (deviates) { Assert.That(ok, Is.False, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

            Assert.That(ok, Is.True, error);

            var parsed = (JObject) Vector["parsed"]!;
            using (Assert.EnterMultipleScope())
            {
                Assert.That(payURI!.MerchantBaseURL, Is.EqualTo(parsed["merchantBaseURL"]!.Value<String>()));
                Assert.That(payURI.OrderId,          Is.EqualTo(parsed["orderId"]!.Value<String>()));
                Assert.That(payURI.SessionId,        Is.EqualTo(parsed["sessionId"]?.Value<String>()));
                Assert.That(payURI.ClaimToken,       Is.EqualTo(parsed["claimToken"]?.Value<String>()));
            }

        }


        [Test, TestCaseSource(nameof(Steps))]
        public void StepDocument(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var expected  = Vector["expected"]!.Value<String>()!;
            var deviates  = VectorFiles.Deviates(Vector);

            if (expected is not "accepted" and not "refused")
                Assert.Fail($"A vector expecting '{expected}' is not known to this harness: the vector files are newer than the harness!");

            var docRef = (JObject) Vector["document"]!;

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (expected == "refused" && ((JArray) docRef["patch"]!).Count > 0)
                AssertControlOnce($"step\0{docRef["file"]}\0{docRef["pointer"]}",
                                  () => EVTalerStep.TryParse(VectorFiles.RunDocument(docRef), out _, out var err) ? null : err ?? "Refused!",
                                  "The unpatched step document is refused already");

            var doc = VectorFiles.Patched(docRef);
            var ok  = EVTalerStep.TryParse(doc, out var step, out var error);

            if (expected == "refused")
            {
                if (deviates) { Assert.That(ok, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                Assert.That(ok, Is.False, "The step document was accepted");
                AssertRefusalReason(error, Vector);
                return;
            }

            if (deviates) { Assert.That(ok, Is.False, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

            Assert.That(ok, Is.True, error);
            Assert.That(CanonicalJSON.Serialize(step!.ToJSON()), Is.EqualTo(Vector["canonical"]!.Value<String>()));

        }


        [Test, TestCaseSource(nameof(SignedMeterValues))]
        public void SignedMeterValue(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var expected  = Vector["expected"]!.Value<String>()!;
            var deviates  = VectorFiles.Deviates(Vector);

            if (expected is not "accepted" and not "refused")
                Assert.Fail($"A vector expecting '{expected}' is not known to this harness: the vector files are newer than the harness!");

            var (station, _, _) = EvidenceOf(Vector);
            var evseId          = Vector["evseId"]!.Value<String>()!;
            var docRef          = (JObject) Vector["document"]!;

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (expected == "refused" && ((JArray) docRef["patch"]!).Count > 0)
                AssertControlOnce($"meter\0{EvidenceKeyOf(Vector)}\0{docRef["file"]}\0{docRef["pointer"]}",
                                  () => EVTalerSignedMeterValue.TryParse(VectorFiles.RunDocument(docRef), out var controlMv, out var err) &&
                                        EVTalerSignedMeterValue.TryVerify(station, evseId, controlMv, VerifyOCMF, out _, out err)
                                            ? null
                                            : err ?? "Refused!",
                                  "The unpatched signed meter value is refused already");

            var doc = VectorFiles.Patched(docRef);
            EVTalerVerifiedMeterValue? verified = null;

            var ok = EVTalerSignedMeterValue.TryParse(doc, out var mv, out var error) &&
                     EVTalerSignedMeterValue.TryVerify(station, evseId, mv, VerifyOCMF, out verified, out error);

            if (expected == "refused")
            {
                if (deviates) { Assert.That(ok, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                Assert.That(ok, Is.False, "The signed meter value was accepted");
                AssertRefusalReason(error, Vector);
                return;
            }

            if (deviates) { Assert.That(ok, Is.False, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

            Assert.That(ok, Is.True, error);

            var expectedVerified = (JObject) Vector["verified"]!;
            using (Assert.EnterMultipleScope())
            {
                Assert.That(verified!.KeyId,                                                                              Is.EqualTo(expectedVerified["keyId"]!.Value<String>()));
                Assert.That(verified.SignedBy,                                                                            Is.EqualTo(expectedVerified["signedBy"]!.Value<String>()));
                Assert.That(verified.Reading.MeterSerialNumber,                                                           Is.EqualTo(expectedVerified["meterSerialNumber"]!.Value<String>()));
                Assert.That(verified.Reading.Timestamp.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture),
                                                                                                                          Is.EqualTo(expectedVerified["timestamp"]!.Value<String>()));
                Assert.That(EVTalerAmounts.WriteDecimal(verified.Reading.Energy),                                         Is.EqualTo(expectedVerified["energy"]!.Value<String>()));
            }

        }


        [Test, TestCaseSource(nameof(ContractTerms))]
        public void ContractTerm(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var expected  = Vector["expected"]!.Value<String>()!;
            var deviates  = VectorFiles.Deviates(Vector);

            if (expected is not "accepted" and not "refused")
                Assert.Fail($"A vector expecting '{expected}' is not known to this harness: the vector files are newer than the harness!");

            var (station, priceStatements, evidence) = EvidenceOf(Vector);
            var evidenceKey = EvidenceKeyOf(Vector);
            var stepIndex   = Vector["stepIndex"]!.Value<Int32>();
            var previous    = stepIndex > 0 ? VerifyFixtureSteps(evidenceKey, station, priceStatements, evidence, stepIndex)[^1] : null;

            EVTalerPayURI? payURI = null;
            if (Vector["payURI"]?.Value<String>() is String payURIText &&
                !EVTalerPayURI.TryParse(payURIText, out payURI, out var payURIError))
            {
                throw new InvalidOperationException($"Fixture payURI '{payURIText}' does not read: {payURIError}");
            }

            var docRef = (JObject) Vector["document"]!;

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (expected == "refused" && ((JArray) docRef["patch"]!).Count > 0)
                AssertControlOnce($"terms\0{evidenceKey}\0{stepIndex}\0{Vector["payURI"]}\0{docRef["file"]}\0{docRef["pointer"]}",
                                  () => EVTalerContractTerms.TryParse(VectorFiles.RunDocument(docRef), out var controlTerms, out var err) &&
                                        controlTerms.TryVerify(station, priceStatements, previous, VerifyOCMF, out _, out err, payURI)
                                            ? null
                                            : err ?? "Refused!",
                                  "The unpatched contract terms are refused already");

            var doc = VectorFiles.Patched(docRef);
            EVTalerVerifiedStep? verified = null;

            var ok = EVTalerContractTerms.TryParse(doc, out var terms, out var error) &&
                     terms.TryVerify(station, priceStatements, previous, VerifyOCMF, out verified, out error, payURI);

            if (expected == "refused")
            {
                if (deviates) { Assert.That(ok, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                Assert.That(ok, Is.False, "The contract terms were accepted");
                AssertRefusalReason(error, Vector);
                return;
            }

            if (deviates) { Assert.That(ok, Is.False, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

            Assert.That(ok, Is.True, error);

            var expectedVerified = (JObject) Vector["verified"]!;
            using (Assert.EnterMultipleScope())
            {
                Assert.That(verified!.Terms.OrderId,                                                      Is.EqualTo(expectedVerified["orderId"]!.Value<String>()));
                Assert.That(verified.Currency,                                                            Is.EqualTo(expectedVerified["currency"]!.Value<String>()));
                Assert.That(EVTalerAmounts.Write(verified.Terms.Amount, verified.Currency),               Is.EqualTo(expectedVerified["amount"]!.Value<String>()));
                Assert.That(verified.AmountCheck,                                                         Is.EqualTo(expectedVerified["amountCheck"]!.Value<String>()));
                Assert.That(EVTalerAmounts.Write(verified.StepPrice!.Value, verified.Currency),           Is.EqualTo(expectedVerified["stepPrice"]!.Value<String>()));

                if (expectedVerified["flatFee"] is JToken flatFee)
                    Assert.That(EVTalerAmounts.Write(verified.FlatFee!.Value, verified.Currency),         Is.EqualTo(flatFee.Value<String>()));

                if (expectedVerified["reserve"] is JToken reserve)
                    Assert.That(EVTalerAmounts.Write(verified.Reserve!.Value, verified.Currency),         Is.EqualTo(reserve.Value<String>()));

                if (expectedVerified["startEnergy"] is JToken startEnergy)
                    Assert.That(EVTalerAmounts.WriteDecimal(verified.Start!.Reading.Energy),              Is.EqualTo(startEnergy.Value<String>()));
            }

        }


        [Test, TestCaseSource(nameof(Settlements))]
        public void Settlement(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var expected  = Vector["expected"]!.Value<String>()!;
            var deviates  = VectorFiles.Deviates(Vector);

            if (expected is not "accepted" and not "refused")
                Assert.Fail($"A vector expecting '{expected}' is not known to this harness: the vector files are newer than the harness!");

            var (station, priceStatements, evidence) = EvidenceOf(Vector);
            var evidenceKey = EvidenceKeyOf(Vector);
            var stepCount   = Vector["stepCount"]!.Value<Int32>();
            var steps       = VerifyFixtureSteps(evidenceKey, station, priceStatements, evidence, stepCount);
            var docRef      = (JObject) Vector["document"]!;

            // The control: the unpatched document passes the same check, so the refusal is the patch's doing.
            if (expected == "refused" && ((JArray) docRef["patch"]!).Count > 0)
                AssertControlOnce($"settlement\0{evidenceKey}\0{stepCount}\0{docRef["file"]}\0{docRef["pointer"]}",
                                  () => EVTalerSettlement.TryParse(VectorFiles.RunDocument(docRef), out var controlSettlement, out var err) &&
                                        controlSettlement.TryVerify(station, steps, VerifyOCMF, out _, out err)
                                            ? null
                                            : err ?? "Refused!",
                                  "The unpatched settlement statement is refused already");

            var doc = VectorFiles.Patched(docRef);
            EVTalerSettlementVerification? verification = null;

            var ok = EVTalerSettlement.TryParse(doc, out var settlement, out var error) &&
                     settlement.TryVerify(station, steps, VerifyOCMF, out verification, out error);

            if (expected == "refused")
            {
                if (deviates) { Assert.That(ok, Is.True, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }
                Assert.That(ok, Is.False, "The settlement statement was accepted");
                AssertRefusalReason(error, Vector);
                return;
            }

            if (deviates) { Assert.That(ok, Is.False, "Pinned: the known deviation no longer holds - remove the marker in the generator"); return; }

            Assert.That(ok, Is.True, error);

            var expectedVerified = (JObject) Vector["verified"]!;
            var currency         = verification!.Settlement.Currency;
            using (Assert.EnterMultipleScope())
            {
                Assert.That(EVTalerAmounts.WriteDecimal(verification.Energy),                             Is.EqualTo(expectedVerified["energy"]!.Value<String>()));
                Assert.That(EVTalerAmounts.Write(verification.ComputedPrice!.Value, currency),            Is.EqualTo(expectedVerified["computedPrice"]!.Value<String>()));
                Assert.That(verification.PriceCheck,                                                      Is.EqualTo(expectedVerified["priceCheck"]!.Value<String>()));
                Assert.That(EVTalerAmounts.Write(verification.Settlement.Paid, currency),                 Is.EqualTo(expectedVerified["paid"]!.Value<String>()));
                Assert.That(EVTalerAmounts.Write(verification.Settlement.Refunded, currency),             Is.EqualTo(expectedVerified["refunded"]!.Value<String>()));
                Assert.That(EVTalerAmounts.WriteDecimal(verification.Start.Reading.Energy),               Is.EqualTo(expectedVerified["startEnergy"]!.Value<String>()));
                Assert.That(EVTalerAmounts.WriteDecimal(verification.End.Reading.Energy),                 Is.EqualTo(expectedVerified["endEnergy"]!.Value<String>()));
            }

        }

    }

}
