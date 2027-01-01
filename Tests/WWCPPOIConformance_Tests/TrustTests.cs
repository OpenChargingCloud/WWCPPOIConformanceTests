/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
    /// poi-trust.json: station proofs of the example network of SPECIFICATION.md section 6, signed with its keys, checked
    /// against a trust anchor at a point in time: what a verifier must take and refuse (8.4 to 8.6); and the key
    /// statements of its operator one after the other, against the identity keys a verifier trusts (8.6, Succession).
    /// </summary>
    [TestFixture]
    public class TrustTests
    {

        public static IEnumerable<TestCaseData> StationProofs()  => VectorFiles.Cases(VectorFiles.Trust, "stationProofs");


        [Test]
        public void VectorsAreLoaded()

            => Assert.That(StationProofs().Count(), Is.GreaterThanOrEqualTo(15));


        [TestCaseSource(nameof(StationProofs))]
        public void A_station_proof_against_a_trust_anchor(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var text = (String Name) => Vector[Name]!.Value<String>()!;

            var proofJSON = (JObject) POIJSON.Read(text("proof"));

            // The root the proof leads to, whatever its attestations: also a proof refused for one of them, e.g. one without
            // a validUntil, leads to it.
            var unattested = (JObject) proofJSON.DeepClone();
            unattested.Remove(RoamingNetworkProof.PropertyKeys.Attestations);

            Assert.That(RoamingNetworkTrustAnchor.TryParse((JObject) POIJSON.Read(text("trustAnchor")), out var anchor, out var error), Is.True, error);
            Assert.That(RoamingNetworkProof.TryParse(unattested, out var network, out error),                                            Is.True, error);
            Assert.That(network!.TryCalculateETag(out var root, out error),                                                              Is.True, error);
            Assert.That(root.ToString(),                                                                                                  Is.EqualTo(text("root")));

            // A proof whose attestations can not be read is refused, as one they do not attest.
            var taken    = RoamingNetworkProof.TryParse(proofJSON, out var proof, out error) &&
                           VerifiedChargingStation.TryVerify(anchor!, proof, out _, out error, EVSEId: text("evseId"), At: HistoryTests.Time(text("at")));
            var accepted = text("expected") == "accepted";

            // A known deviation is pinned: the day it is gone, this turns red and the marker is removed in the generator.
            if (VectorFiles.Deviates(Vector))
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
            else
            {
                Assert.That(taken, Is.EqualTo(accepted),  () => $"{text("description")} ({text("basis")}): {(taken ? "taken" : error)}");
                if (!accepted)
                    VectorFiles.AssertReason(Vector, error);
            }

            TestContext.Out.WriteLine(taken ? "Taken." : $"Refused: {error}");

        }


        public static IEnumerable<TestCaseData> TrustAnchors()  => VectorFiles.Cases(VectorFiles.Trust, "trustAnchors");


        [Test]
        public void TrustAnchorsAreLoaded()

            => Assert.That(TrustAnchors().Count(), Is.GreaterThanOrEqualTo(8));


        /// <summary>
        /// A trust anchor by itself, as JSON or as the text of its QR code or its URL (8.6): taken, its JSON and its QR code
        /// those of the vector, or refused as it is read, next to its control.
        /// </summary>
        [TestCaseSource(nameof(TrustAnchors))]
        public void A_trust_anchor_by_itself(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var text      = (String Name) => Vector[Name]!.Value<String>()!;
            var accepted  = text("expected") == "accepted";
            var scanned   = text("form") == "text";

            Boolean Read(String Given, out RoamingNetworkTrustAnchor? Anchor, out String? Error)
                => scanned
                       ? RoamingNetworkTrustAnchor.TryParse(Given,                         out Anchor, out Error)
                       : RoamingNetworkTrustAnchor.TryParse((JObject) POIJSON.Read(Given), out Anchor, out Error);

            var taken     = Read(text("trustAnchor"), out var anchor, out var error);

            if (!accepted)
                Assert.That(Read(text("control"), out _, out var controlError), Is.True, () => $"{Vector["id"]}: its control must be accepted, got: {controlError}");

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            Assert.That(taken, Is.EqualTo(accepted), () => $"{text("description")} ({text("basis")}): {(taken ? "taken" : error)}");

            if (!accepted)
            {
                VectorFiles.AssertReason(Vector, error);
                return;
            }

            using (Assert.EnterMultipleScope())
            {
                Assert.That(CanonicalJSON.Serialize(anchor!.ToJSON()),  Is.EqualTo(text("json")));
                Assert.That(anchor.ToQRCode(),                          Is.EqualTo(text("qrCode")));
            }

        }


        public static IEnumerable<TestCaseData> KeyStatementChains()  => VectorFiles.Cases(VectorFiles.Trust, "keyStatementChains");


        [Test]
        public void ChainsAreLoaded()

            => Assert.That(KeyStatementChains().Count(), Is.GreaterThanOrEqualTo(25));


        /// <summary>
        /// The key statements of an operator one after the other, the oldest first, against the identity keys a verifier
        /// trusts per holder (8.6, Succession): taken with the holders of the keys of the last one, or refused, where
        /// the vector names a reason, for that.
        /// </summary>
        [TestCaseSource(nameof(KeyStatementChains))]
        public void Key_statements_one_after_the_other(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var text        = (String Name) => Vector[Name]!.Value<String>()!;
            var statements  = new List<RoamingNetworkKeyStatement>();
            String? readError = null;

            // A key statement that can not be read ends the succession: nothing after it is looked at.
            foreach (var json in (JArray) ((JObject) POIJSON.Read(text("keyStatements")))["keyStatements"]!)
            {

                if (!RoamingNetworkKeyStatement.TryParse((JObject) json, out var statement, out readError))
                    break;

                statements.Add(statement);

            }

            var others      = new List<POIPublicKey>();

            foreach (var keyText in VectorFiles.Strings(Vector, "otherIdentityKeys"))
            {
                Assert.That(POIPublicKey.TryParse((JObject) POIJSON.Read(keyText), out var key, out var keyError), Is.True, keyError);
                others.Add(key!);
            }

            var trusted     = ((JArray) Vector["trustedHolders"]!).Select(holder => (IEnumerable<String>) [ .. holder.Select(id => id.Value<String>()!) ]).ToArray();

            RoamingNetworkKeyStatement?           verified  = null;
            IReadOnlyDictionary<String, String>?  holderOf  = null;
            var                                   error     = readError;

            var taken       = readError is null &&
                              RoamingNetworkKeyStatement.TryVerifyChain(statements,
                                                                        trusted,
                                                                        out verified,
                                                                        out holderOf,
                                                                        out error,
                                                                        Vector["minConsensus"]?.Value<Byte>() ?? 1,
                                                                        HistoryTests.Time(text("at")),
                                                                        others);
            var accepted    = text("expected") == "accepted";

            // A known deviation is pinned: the day it is gone, this turns red and the marker is removed in the generator.
            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            Assert.That(taken, Is.EqualTo(accepted), () => $"{text("description")} ({text("basis")}): {(taken ? "taken" : error)}");

            if (taken)
            {
                Assert.That(ReferenceEquals(verified, statements[^1]), Is.True, "The key statement verified is the last one");
                Assert.That(holderOf!.OrderBy(pair => pair.Key, StringComparer.Ordinal).Select(pair => $"{pair.Key}: {pair.Value}"),
                            Is.EqualTo(((JObject) Vector["holderOf"]!).Properties().OrderBy(property => property.Name, StringComparer.Ordinal).Select(property => $"{property.Name}: {property.Value.Value<String>()}")));
            }

            else
                VectorFiles.AssertReason(Vector, error);

            TestContext.Out.WriteLine(taken ? "Taken." : $"Refused: {error}");

        }


        public static IEnumerable<TestCaseData> OfferProofs()  => VectorFiles.Cases(VectorFiles.Trust, "offerProofs");


        [Test]
        public void OfferProofsAreLoaded()

            => Assert.That(OfferProofs().Count(), Is.GreaterThanOrEqualTo(15));


        /// <summary>
        /// Offer proofs of an EVSE, optionally including an e-mobility provider, against a trust anchor at a point in time
        /// (8.4 and 14.7): complete offer arrays, strong operator groups, weak provider groups and absence bounds, time-zone
        /// opening-time evaluation, and Precedes resolution.
        /// </summary>
        [TestCaseSource(nameof(OfferProofs))]
        public void An_offer_proof_against_a_trust_anchor(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var text       = (String Name) => Vector[Name]!.Value<String>()!;
            var providerId = Vector["eMobilityProviderId"]?.Value<String>();
            var at         = HistoryTests.Time(text("at"));
            var proofJSON  = (JObject) POIJSON.Read(text("proof"));

            var unattested = (JObject) proofJSON.DeepClone();
            unattested.Remove(RoamingNetworkProof.PropertyKeys.Attestations);

            Assert.That(RoamingNetworkTrustAnchor.TryParse((JObject) POIJSON.Read(text("trustAnchor")), out var anchor, out var error), Is.True, error);
            Assert.That(RoamingNetworkProof.TryParse(unattested, out var network, out error),                                            Is.True, error);
            Assert.That(network!.TryCalculateETag(out var root, out error),                                                              Is.True, error);
            Assert.That(root.ToString(),                                                                                                  Is.EqualTo(text("root")));

            // The control is asked for the same, or for what a "controlQuery" names.
            var controlQuery = (JObject) (Vector["controlQuery"] ?? Vector);

            VerifiedChargingTariffOffers? offers = null;
            var taken    = RoamingNetworkProof.TryParse(proofJSON, out var proof, out error) &&
                           VerifiedChargingTariffOffers.TryVerify(anchor!, proof, text("evseId"), out offers, out error, providerId, at);
            var accepted = text("expected") == "accepted";

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            if (!accepted)
            {
                var controlJSON = (JObject) POIJSON.Read(text("control"));
                Assert.That(RoamingNetworkProof.TryParse(controlJSON, out var controlProof, out var controlError) &&
                            VerifiedChargingTariffOffers.TryVerify(anchor!, controlProof, controlQuery["evseId"]!.Value<String>()!, out _, out controlError, controlQuery["eMobilityProviderId"]?.Value<String>(), at),
                            Is.True,
                            () => $"{Vector["id"]}: its control must be accepted, got: {controlError}");

                Assert.That(taken, Is.False, () => $"{text("description")} ({text("basis")}): taken instead of refused");

                VectorFiles.AssertReason(Vector, error);

                TestContext.Out.WriteLine($"Refused: {error}");
                return;
            }

            Assert.That(taken, Is.True, () => $"{text("description")} ({text("basis")}): {error}");

            var expected = (JObject) Vector["result"]!;
            var idsOf    = (IEnumerable<JObject> Items) => Items.Select(item => item["@id"]!.Value<String>()!).ToArray();

            using (Assert.EnterMultipleScope())
            {
                Assert.That(offers!.TimeZone,                              Is.EqualTo(expected["timeZone"]?.Value<String>()));
                Assert.That(idsOf(offers.RegularTariffs),                  Is.EqualTo(VectorFiles.Strings(expected, "regularTariffIds")));
                Assert.That(offers.Provider is not null,                   Is.EqualTo(expected["providerPresent"]!.Value<Boolean>()));
                Assert.That(idsOf(offers.OperatorCoveringOffers),          Is.EqualTo(VectorFiles.Strings(expected, "operatorCoveringOfferIds")));
                Assert.That(idsOf(offers.OperatorApplicableOffers),        Is.EqualTo(VectorFiles.Strings(expected, "operatorApplicableOfferIds")));
                Assert.That(idsOf(offers.ProviderCoveringOffers),          Is.EqualTo(VectorFiles.Strings(expected, "providerCoveringOfferIds")));
                Assert.That(offers.ProviderApplicableOffer?["@id"]?.Value<String>(), Is.EqualTo(expected["providerApplicableOfferId"]?.Value<String>()));
                Assert.That(idsOf(offers.ApplicableOffers),                Is.EqualTo(VectorFiles.Strings(expected, "applicableOfferIds")));
                Assert.That(offers.ExhaustionStatus,                       Is.EqualTo("not-proven"));
                Assert.That(offers.SessionEligibility,                     Is.EqualTo("not-proven"));
            }

            TestContext.Out.WriteLine("Taken.");

        }

    }

}
