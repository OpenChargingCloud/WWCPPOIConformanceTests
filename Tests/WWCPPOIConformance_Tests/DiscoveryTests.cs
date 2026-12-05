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

using System.Collections.Immutable;
using System.Globalization;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-discovery.json: curator-signed roaming-network trust-anchor and witness discovery lists
    /// (SPECIFICATION.md, sections 8.8, 10.7, 13.4 and 14.12), M-of-N curator quorum verification,
    /// sequence anti-rollback, anti-Sybil independence checks, and review-before-trust selection materialization.
    /// </summary>
    [TestFixture]
    public class DiscoveryTests
    {

        public static IEnumerable<TestCaseData> TrustLists() => VectorFiles.Cases(VectorFiles.Discovery, "trustLists");
        public static IEnumerable<TestCaseData> Reviews()    => VectorFiles.Cases(VectorFiles.Discovery, "reviews");


        [Test]
        public void VectorsAreLoaded()
        {
            Assert.That(TrustLists().Count(), Is.GreaterThanOrEqualTo(18));
            Assert.That(Reviews().   Count(), Is.GreaterThanOrEqualTo(10));
        }


        [TestCaseSource(nameof(TrustLists))]
        public void Curator_signed_trust_list_verification(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var accepted = Vector["expected"]!.Value<String>() == "accepted";
            var taken    = TryRunTrustList(Vector, out var actual, out var error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker!");
                return;
            }

            if (!accepted)
            {
                var control = (JObject) Vector["control"]!;
                Assert.That(TryRunTrustList(control, out _, out var controlError),
                            Is.True,
                            () => $"{Vector["id"]}: its control must be accepted, got: {controlError}");

                Assert.That(taken, Is.False, () => $"{Vector["description"]} ({Vector["basis"]}): taken instead of refused");

                if (Vector["reason"]?.Value<String>() is String reason)
                    Assert.That(error, Does.Contain(reason), $"{Vector["id"]}: refused, but not for what it is about");

                return;
            }

            Assert.That(taken, Is.True, () => $"{Vector["description"]} ({Vector["basis"]}): {error}");

            var expected = (JObject) Vector["result"]!;
            Assert.That(CanonicalJSON.Serialize(actual!),
                        Is.EqualTo(CanonicalJSON.Serialize(expected)),
                        () => $"{Vector["id"]}: normalized verified trust list differs");

        }


        [TestCaseSource(nameof(Reviews))]
        public void Review_before_trust_and_selection_materialization(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var accepted = Vector["expected"]!.Value<String>() == "accepted";
            var taken    = TryRunReview(Vector, out var actual, out var error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker!");
                return;
            }

            if (!accepted)
            {
                var control = (JObject) Vector["control"]!;
                Assert.That(TryRunReview(control, out _, out var controlError),
                            Is.True,
                            () => $"{Vector["id"]}: its control must be accepted, got: {controlError}");

                Assert.That(taken, Is.False, () => $"{Vector["description"]} ({Vector["basis"]}): taken instead of refused");

                if (Vector["reason"]?.Value<String>() is String reason)
                    Assert.That(error, Does.Contain(reason), $"{Vector["id"]}: refused, but not for what it is about");

                return;
            }

            Assert.That(taken, Is.True, () => $"{Vector["description"]} ({Vector["basis"]}): {error}");

            var expected = (JObject) Vector["result"]!;
            Assert.That(CanonicalJSON.Serialize(actual!),
                        Is.EqualTo(CanonicalJSON.Serialize(expected)),
                        () => $"{Vector["id"]}: normalized review materialization differs");

        }


        private static Boolean TryVerifyCase(JObject             Case,
                                             out VerifiedTrustList? Verified,
                                             out String?            Error)
        {

            Verified = null;

            var curatorText = Case["curator"]!.  Value<String>()!;
            var listText    = Case["trustList"]!.Value<String>()!;

            if (!TrustListCuratorAnchor.TryParse(curatorText, out var curator, out Error))
                return false;

            if (!TrustList.TryParse(listText, out var list, out Error))
                return false;

            DateTimeOffset? at = Case["at"]?.Value<String>() is String atText
                                     ? DateTimeOffset.Parse(atText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
                                     : null;

            TrustListChainState? previous = null;
            if (Case["previous"] is JObject prevObj)
            {
                previous = new TrustListChainState(
                    prevObj["issuerId"]!.Value<String>()!,
                    (UInt64) prevObj["sequence"]!.Value<Int64>(),
                    prevObj["digest"]!.Value<String>()!,
                    DateTimeOffset.Parse(prevObj["signedAt"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
                );
            }

            return list.TryVerify(curator, out Verified, out Error, at, previous);

        }


        private static Boolean TryRunTrustList(JObject      Case,
                                               out JObject? Actual,
                                               out String?  Error)
        {

            Actual = null;

            if (!TryVerifyCase(Case, out var verified, out Error) || verified is null)
                return false;

            var networkPolicyIds = new JObject();
            foreach (var net in verified.List.Networks)
                networkPolicyIds[net.TrustAnchor.Id.ToString()] = net.PolicyId;

            var witnessFingerprints = new JObject();
            foreach (var wit in verified.List.Witnesses)
                witnessFingerprints[wit.Id] = wit.Fingerprint;

            Actual = new JObject(
                new JProperty("issuerId",              verified.List.Issuer.Id),
                new JProperty("sequence",              verified.List.Sequence),
                new JProperty("listDigest",            verified.ListDigest),
                new JProperty("curatorFingerprint",    verified.CuratorFingerprint),
                new JProperty("requiredConsensus",     (Int32) verified.RequiredConsensus),
                new JProperty("signedByHolderIndices", new JArray(verified.SignedByHolderIndices.Select(i => (Int32) i))),
                new JProperty("networkIds",            new JArray(verified.List.Networks. Select(n => n.TrustAnchor.Id.ToString()))),
                new JProperty("networkPolicyIds",      networkPolicyIds),
                new JProperty("witnessIds",            new JArray(verified.List.Witnesses.Select(w => w.Id))),
                new JProperty("witnessFingerprints",   witnessFingerprints)
            );
            return true;

        }


        private static Boolean TryRunReview(JObject      Case,
                                            out JObject? Actual,
                                            out String?  Error)
        {

            Actual = null;

            if (!TryVerifyCase(Case, out var verified, out Error) || verified is null)
                return false;

            var localAnchors = new List<RoamingNetworkTrustAnchor>();
            if (Case["localAnchors"] is JArray rawAnchors)
            {
                foreach (var item in rawAnchors)
                {
                    if (POIJSON.Read(item.Value<String>()!) is not JObject anchorObj ||
                        !RoamingNetworkTrustAnchor.TryParse(anchorObj, out var anchor, out Error))
                    {
                        Error ??= "Invalid localAnchor in test vector!";
                        return false;
                    }
                    localAnchors.Add(anchor);
                }
            }

            var localWitnesses = new List<LocalWitnessTrustState>();
            if (Case["localWitnesses"] is JArray rawWitnesses)
            {
                foreach (var item in rawWitnesses.OfType<JObject>())
                {
                    localWitnesses.Add(new LocalWitnessTrustState(
                        item["id"]!.Value<String>()!,
                        item["organization"]?.Value<String>(),
                        [ .. ((JArray) item["keyIds"]!).Select(k => k.Value<String>()!) ],
                        item["fingerprint"]?.Value<String>()
                    ));
                }
            }

            var review = TrustListReview.Create(verified, localAnchors, localWitnesses);

            var selObj       = Case["selection"] as JObject;
            var approvedNets = (selObj?["approvedNetworkIds"] as JArray)?.Select(t => t.Value<String>()!).ToArray();
            var approvedWits = (selObj?["approvedWitnessIds"] as JArray)?.Select(t => t.Value<String>()!).ToArray();
            var allowWarn    = selObj?["allowWarnings"]?.Value<Boolean>() == true;

            if (!review.TryApplySelection(out var selection, out Error, approvedNets, approvedWits, allowWarn) || selection is null)
                return false;

            var networkDiffs = new JObject();
            foreach (var n in review.Networks)
                networkDiffs[n.RoamingNetworkId] = n.DiffStatus;

            var witnessDiffs = new JObject();
            foreach (var w in review.Witnesses)
                witnessDiffs[w.WitnessId] = w.DiffStatus;

            var result = new JObject(
                new JProperty("listDigest",                 review.ListDigest),
                new JProperty("curatorFingerprint",         review.CuratorFingerprint),
                new JProperty("networkDiffs",               networkDiffs),
                new JProperty("witnessDiffs",               witnessDiffs),
                new JProperty("importedNetworkIds",         new JArray(selection.TrustAnchors.Keys.Order(StringComparer.Ordinal))),
                new JProperty("importedWitnessIds",         new JArray(selection.Witnesses.Select(w => w.Id).Order(StringComparer.Ordinal))),
                new JProperty("checkpointWitnessCountRnDe", selection.CheckpointWitnessesFor("rn-de").Length)
            );

            var pubWitnessCountRnDe = selection.Witnesses.Count(w => w.Networks.Contains("rn-de", StringComparer.Ordinal) &&
                                                                     w.PublicationKeys.Length > 0);
            if (pubWitnessCountRnDe >= 2)
            {
                if (!selection.TryCreatePublicationPolicy("rn-de", 2, out var policy, out Error) || policy is null)
                    return false;

                result["publicationPolicyRnDe"] = new JObject(
                    new JProperty("requiredOrganizations", (Int32) policy.RequiredOrganizations),
                    new JProperty("witnessIds",            new JArray(policy.Witnesses.Select(w => w.Id).Order(StringComparer.Ordinal)))
                );
            }

            Actual = result;
            return true;

        }

    }

}
