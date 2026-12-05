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

using System.Globalization;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-status.json: optional CPO-signed operational status statements (SPECIFICATION.md, section 12.6),
    /// privacy-preserving reservation commitments, checkpoint Merkle inclusion proofs, point-in-time station status
    /// selection and deterministic AFIR/SLA availability verification (section 14.11).
    /// </summary>
    [TestFixture]
    public class StatusTests
    {

        public static IEnumerable<TestCaseData> Statements()   => VectorFiles.Cases(VectorFiles.Status, "statements");
        public static IEnumerable<TestCaseData> PointInTime()  => VectorFiles.Cases(VectorFiles.Status, "pointInTime");
        public static IEnumerable<TestCaseData> Availability() => VectorFiles.Cases(VectorFiles.Status, "availability");


        [Test]
        public void VectorsAreLoaded()
        {
            Assert.That(Statements().  Count(), Is.GreaterThanOrEqualTo(14));
            Assert.That(PointInTime(). Count(), Is.GreaterThanOrEqualTo(10));
            Assert.That(Availability().Count(), Is.GreaterThanOrEqualTo(12));
        }


        [TestCaseSource(nameof(Statements))]
        public void Operational_status_statement_verification(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var accepted = Vector["expected"]!.Value<String>() == "accepted";
            var taken    = TryRunStatement(Vector, out var actual, out var error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker!");
                return;
            }

            if (!accepted)
            {
                var control = (JObject) Vector["control"]!;
                Assert.That(TryRunStatement(control, out _, out var controlError),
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
                        () => $"{Vector["id"]}: normalized status statement differs");

        }


        [TestCaseSource(nameof(PointInTime))]
        public void Point_in_time_station_status_verification(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var accepted = Vector["expected"]!.Value<String>() == "accepted";
            var taken    = TryRunPointInTime(Vector, out var actual, out var error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker!");
                return;
            }

            if (!accepted)
            {
                var control = (JObject) Vector["control"]!;
                Assert.That(TryRunPointInTime(control, out _, out var controlError),
                            Is.True,
                            () => $"{Vector["id"]}: its control must be accepted, got: {controlError}");

                Assert.That(taken, Is.False, () => $"{Vector["description"]} ({Vector["basis"]}): taken instead of refused");

                if (Vector["reason"]?.Value<String>() is String reason)
                    Assert.That(error, Does.Contain(reason), $"{Vector["id"]}: refused, but not for what it is about");

                return;
            }

            Assert.That(taken, Is.True, () => $"{Vector["description"]} ({Vector["basis"]}): {error}");

            var expected = (JArray) Vector["result"]!;
            Assert.That(CanonicalJSON.Serialize(actual!),
                        Is.EqualTo(CanonicalJSON.Serialize(expected)),
                        () => $"{Vector["id"]}: normalized point-in-time status list differs");

        }


        [TestCaseSource(nameof(Availability))]
        public void Windowed_AFIR_status_availability_verification(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var accepted = Vector["expected"]!.Value<String>() == "accepted";
            var taken    = TryRunAvailability(Vector, out var actual, out var error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.EqualTo(!accepted), () => $"The known deviation is gone ({error ?? "taken"}): remove the knownDeviations marker!");
                return;
            }

            if (!accepted)
            {
                var control = (JObject) Vector["control"]!;
                Assert.That(TryRunAvailability(control, out _, out var controlError),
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
                        () => $"{Vector["id"]}: normalized status availability differs");

        }


        #region Helpers

        private static DateTimeOffset ParseTime(String Text)
            => DateTimeOffset.Parse(Text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);


        private static Boolean TryRunStatement(JObject      Case,
                                               out JObject? Result,
                                               out String?  Error)
        {

            Result = null;

            var roamingNetworkId = Case["roamingNetworkId"]!.Value<String>()!;
            var operatorId       = Case["operatorId"]!.      Value<String>()!;
            var statementText    = Case["statement"]!.       Value<String>()!;

            var signingKeys = new List<POIPublicKey>();
            foreach (var keyToken in (JArray) Case["signingKeys"]!)
            {
                if (!POIPublicKey.TryParse((JObject) POIJSON.Read(keyToken.Value<String>()!), out var key, out Error))
                    return false;
                signingKeys.Add(key!);
            }

            if (!RoamingNetworkStatusStatement.TryParse(statementText, out var statement, out Error))
                return false;

            if (statement!.RoamingNetworkId.ToString() != roamingNetworkId)
            {
                Error = $"The status statement is one of the roaming network '{statement.RoamingNetworkId}', not of '{roamingNetworkId}'!";
                return false;
            }

            if (statement.Signer.ToString() != operatorId)
            {
                Error = $"The status statement is signed by '{statement.Signer}', not by '{operatorId}'!";
                return false;
            }

            if (!statement.TryVerify(signingKeys, out Error))
                return false;

            var json = new JObject {
                ["digest"]      = statement.Digest,
                ["entityType"]  = statement.EntityType,
                ["entityId"]    = statement.EntityId,
                ["sequence"]    = statement.Sequence,
                ["status"]      = statement.Status
            };

            if (statement.AdminStatus is not null)
                json["adminStatus"] = statement.AdminStatus;

            json["usable"] = RoamingNetworkStatusStatement.IsUsableStatus(statement.Status, statement.AdminStatus);

            if (statement.Reservation is POIStatusReservation res)
            {
                json["reservationId"] = res.ReservationId;
                if (res.ExpiresAt.HasValue)
                    json["expiresAt"] = res.ExpiresAt.Value.ToISO8601();
                if (res.EMobilityProviderId.HasValue)
                    json["eMobilityProviderId"] = res.EMobilityProviderId.Value.ToString();
                if (res.HolderCommitment is not null)
                    json["holderCommitment"] = res.HolderCommitment;
            }

            Result = json;
            Error  = null;
            return true;

        }


        private static Boolean TryBuildStation(JObject                      Case,
                                               out VerifiedChargingStation? Station,
                                               out String?                  Error)
        {

            Station = null;

            if (!RoamingNetworkTrustAnchor.TryParse((JObject) POIJSON.Read(Case["trustAnchor"]!.Value<String>()!), out var anchor, out Error))
                return false;

            if (!RoamingNetworkProof.TryParse((JObject) POIJSON.Read(Case["stationProof"]!.Value<String>()!), out var proof, out Error))
                return false;

            return VerifiedChargingStation.TryVerify(anchor!,
                                                     proof!,
                                                     out Station,
                                                     out Error,
                                                     EVSEId: Case["evseId"]!.Value<String>()!,
                                                     At:     ParseTime(Case["stationVerifiedAt"]!.Value<String>()!));

        }


        private static Boolean TryRunPointInTime(JObject     Case,
                                                 out JArray? Result,
                                                 out String? Error)
        {

            Result = null;

            if (!TryBuildStation(Case, out var station, out Error))
                return false;

            var envelope = (JObject) POIJSON.Read(Case["statements"]!.Value<String>()!);
            var list     = new List<RoamingNetworkStatusStatement>();

            foreach (var item in (JArray) envelope["statusStatements"]!)
            {
                if (item is not JObject obj || !RoamingNetworkStatusStatement.TryParse(obj, out var parsed, out Error))
                    return false;
                list.Add(parsed!);
            }

            if (!station!.TryVerifyStatusStatements(list,
                                                    out var statuses,
                                                    out Error,
                                                    At: ParseTime(Case["at"]!.Value<String>()!)))
                return false;

            var array = new JArray();

            foreach (var (key, verified) in statuses!.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                var s     = verified.Statement;
                var entry = new JObject {
                    ["key"]         = key,
                    ["entityType"]  = s.EntityType,
                    ["entityId"]    = s.EntityId,
                    ["sequence"]    = s.Sequence,
                    ["status"]      = s.Status
                };
                if (s.AdminStatus is not null)
                    entry["adminStatus"] = s.AdminStatus;
                entry["usable"]    = RoamingNetworkStatusStatement.IsUsableStatus(s.Status, s.AdminStatus);
                entry["validFrom"] = s.ValidFrom.ToISO8601();
                if (s.ValidUntil.HasValue)
                    entry["validUntil"] = s.ValidUntil.Value.ToISO8601();
                entry["digest"] = verified.Digest;
                if (s.Reservation is POIStatusReservation res)
                    entry["reservationId"] = res.ReservationId;
                array.Add(entry);
            }

            Result = array;
            Error  = null;
            return true;

        }


        private static Boolean TryRunAvailability(JObject      Case,
                                                  out JObject? Result,
                                                  out String?  Error)
        {

            Result = null;

            if (!TryBuildStation(Case, out var station, out Error))
                return false;

            var stmtEnvelope = (JObject) POIJSON.Read(Case["statements"]!.Value<String>()!);
            var statements   = new List<RoamingNetworkStatusStatement>();
            foreach (var item in (JArray) stmtEnvelope["statusStatements"]!)
            {
                if (item is not JObject obj || !RoamingNetworkStatusStatement.TryParse(obj, out var s, out Error))
                    return false;
                statements.Add(s!);
            }

            List<RoamingNetworkCheckpoint>? checkpoints = null;
            if (Case["checkpoints"]?.Value<String>() is String checkpointsText)
            {
                checkpoints = [];
                var cpEnv   = (JObject) POIJSON.Read(checkpointsText);
                foreach (var item in (JArray) cpEnv["checkpoints"]!)
                {
                    if (item is not JObject obj || !RoamingNetworkCheckpoint.TryParse(obj, out var cp, out Error))
                        return false;
                    checkpoints.Add(cp!);
                }
            }

            List<RoamingNetworkStatusStatementProof>? proofs = null;
            if (Case["proofs"]?.Value<String>() is String proofsText)
            {
                proofs    = [];
                var pfEnv = (JObject) POIJSON.Read(proofsText);
                foreach (var item in (JArray) pfEnv["proofs"]!)
                {
                    if (item is not JObject obj || !RoamingNetworkStatusStatementProof.TryParse(obj, out var pf, out Error))
                        return false;
                    proofs.Add(pf!);
                }
            }

            StatusAvailabilityPolicy? policy = null;
            if (Case["policy"] is JObject polObj)
            {
                List<TrustedWitness>? witnesses = null;
                if (polObj["witnesses"] is JArray wArr)
                {
                    witnesses = [];
                    foreach (var wToken in wArr.OfType<JObject>())
                    {
                        if (!POIPublicKey.TryParse((JObject) POIJSON.Read(wToken["publicKey"]!.Value<String>()!), out var wKey, out Error))
                            return false;
                        witnesses.Add(new TrustedWitness(wToken["id"]!.Value<String>()!, wKey!));
                    }
                }

                List<KeyRevocation>? revocations = null;
                if (polObj["revocations"] is JArray rArr)
                {
                    revocations = [];
                    foreach (var rToken in rArr.OfType<JObject>())
                    {
                        revocations.Add(new KeyRevocation(rToken["keyId"]!.Value<String>()!,
                                                          ParseTime(rToken["invalidFrom"]!.Value<String>()!)));
                    }
                }

                policy = new StatusAvailabilityPolicy(
                             MinimumAvailabilityBasisPoints: polObj["minimumAvailabilityBasisPoints"]?.Value<Int32>(),
                             RequireCompleteCoverage:        polObj["requireCompleteCoverage"]?.Value<Boolean>() ?? false,
                             RequireCheckpoints:             polObj["requireCheckpoints"]?.Value<Boolean>()      ?? false,
                             Witnesses:                      witnesses,
                             RequiredWitnesses:              polObj["requiredWitnesses"]?.Value<Int32>()         ?? 0,
                             Revocations:                    revocations
                         );
            }

            if (!VerifiedStatusAvailability.TryVerify(station!,
                                                      Case["entityType"]!.Value<String>()!,
                                                      Case["entityId"]!.  Value<String>()!,
                                                      ParseTime(Case["windowStart"]!.Value<String>()!),
                                                      ParseTime(Case["windowEnd"]!.  Value<String>()!),
                                                      statements,
                                                      out var avail,
                                                      out Error,
                                                      Checkpoints: checkpoints,
                                                      Proofs:      proofs,
                                                      Policy:      policy))
                return false;

            Result = new JObject {
                ["entityType"]              = avail!.EntityType,
                ["entityId"]                = avail.EntityId,
                ["windowStart"]             = avail.WindowStart.ToISO8601(),
                ["windowEnd"]               = avail.WindowEnd.  ToISO8601(),
                ["totalMs"]                 = avail.TotalMs,
                ["upMs"]                    = avail.UpMs,
                ["downMs"]                  = avail.DownMs,
                ["unknownMs"]               = avail.UnknownMs,
                ["availabilityBasisPoints"] = avail.AvailabilityBasisPoints,
                ["meetsTarget"]             = avail.MeetsTarget,
                ["checkpointAnchored"]      = avail.CheckpointIds.Length > 0,
                ["checkpointIds"]           = new JArray(avail.CheckpointIds),
                ["witnessedBy"]             = new JArray(avail.WitnessedBy),
                ["timeline"]                = new JArray(avail.Timeline.Select(seg => {
                    var segObj = new JObject {
                        ["from"]           = seg.From. ToISO8601(),
                        ["until"]          = seg.Until.ToISO8601(),
                        ["durationMs"]     = seg.DurationMs,
                        ["classification"] = seg.Classification
                    };
                    if (seg.Status is not null)
                        segObj["status"] = seg.Status;
                    if (seg.AdminStatus is not null)
                        segObj["adminStatus"] = seg.AdminStatus;
                    if (seg.StatementDigest is not null)
                        segObj["statementDigest"] = seg.StatementDigest;
                    return segObj;
                }))
            };

            Error = null;
            return true;

        }

        #endregion

    }

}
