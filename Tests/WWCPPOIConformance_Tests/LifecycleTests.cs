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
using System.Reflection;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-lifecycle.json: general proofs of absence over ordinal-sorted effectiveTree child arrays,
    /// archived checkpoint statements &amp; GDPR Art. 17 archive redaction, stronger-hash / post-quantum
    /// checkpointEvidenceRecord/v1 renewal chains, and witness-anchored emergency epochRecovery/v1 ceremonies
    /// (SPECIFICATION.md, sections 8.4, 8.6, 10.6, 11.6, 12.7 and 14.12-14.14); and long-term checkpoint evidence
    /// chains and trusted archive segments, which WWCP_POI.TS verifies and WWCP_POI3 not yet (P9 and P10 of the parity
    /// decisions of WWCP_POI.TS 0.8.0): their vectors require the capabilities 'evidenceChain' and 'trustedArchive' and
    /// are skipped here, until WWCP_POI3 provides them.
    /// </summary>
    [TestFixture]
    public class LifecycleTests
    {

        public static IEnumerable<TestCaseData> AbsenceProofs()   => VectorFiles.Cases(VectorFiles.Lifecycle, "absenceProofs");
        public static IEnumerable<TestCaseData> ArchiveSegments() => VectorFiles.Cases(VectorFiles.Lifecycle, "archiveSegments");
        public static IEnumerable<TestCaseData> EvidenceRecords() => VectorFiles.Cases(VectorFiles.Lifecycle, "evidenceRecords");
        public static IEnumerable<TestCaseData> EpochRecoveries() => VectorFiles.Cases(VectorFiles.Lifecycle, "epochRecoveries");
        public static IEnumerable<TestCaseData> EvidenceChains()  => VectorFiles.Cases(VectorFiles.Lifecycle, "evidenceChains");
        public static IEnumerable<TestCaseData> TrustedArchiveSegments() => VectorFiles.Cases(VectorFiles.Lifecycle, "trustedArchiveSegments");


        [Test]
        public void VectorsAreLoaded()
        {
            Assert.That(AbsenceProofs().  Count(), Is.GreaterThanOrEqualTo(10));
            Assert.That(ArchiveSegments().Count(), Is.GreaterThanOrEqualTo(8));
            Assert.That(EvidenceRecords().Count(), Is.GreaterThanOrEqualTo(8));
            Assert.That(EpochRecoveries().Count(), Is.GreaterThanOrEqualTo(8));
            Assert.That(EvidenceChains(). Count(), Is.GreaterThanOrEqualTo(12));
            Assert.That(TrustedArchiveSegments().Count(), Is.GreaterThanOrEqualTo(8));
        }


        /// <summary>
        /// WWCP_POI3 has no counterpart of verifyCheckpointEvidenceChain and verifyTrustedArchiveSegment of WWCP_POI.TS
        /// yet, so their vectors are skipped. This guard turns red as soon as it has one, so that the capability is
        /// added to VectorFiles.Capabilities together with an adapter, instead of the vectors staying skipped.
        /// </summary>
        [TestCase("evidenceChain")]
        [TestCase("trustedArchive")]
        public void Capabilities_WWCP_POI3_does_not_provide_yet(String Capability)
        {

            if (VectorFiles.Capabilities.Contains(Capability))
                Assert.Pass($"WWCP_POI3 provides {Capability}: its vectors run.");

            var (typeNames, owner, methodPart) = Capability switch {
                "evidenceChain"  => (new[] { "CheckpointEvidenceChain", "VerifiedEvidenceChain", "EvidenceChainPolicy" },          typeof(CheckpointEvidenceRecord), "Chain"),
                "trustedArchive" => (new[] { "TrustedArchiveSegment",   "VerifiedTrustedArchiveSegment", "TrustedArchivePolicy" }, typeof(ArchiveSegmentRedactor),   "Trusted"),
                _                => throw new ArgumentException($"No probe of the capability '{Capability}'!")
            };

            Type?[] types;
            try
            {
                types = owner.Assembly.GetTypes();
            }
            catch (ReflectionTypeLoadException e)
            {
                types = e.Types;
            }

            var found = types.OfType<Type>().
                              Where (type   => type.Namespace == "cloud.charging.open.protocols.WWCP.POI" && typeNames.Contains(type.Name)).
                              Select(type   => type.FullName ?? type.Name).
                              Concat(owner.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly).
                                           Where (method => method.Name.Contains(methodPart, StringComparison.Ordinal)).
                                           Select(method => $"{owner.Name}.{method.Name}")).
                              Distinct().
                              ToArray();

            Assert.That(found, Is.Empty, $"WWCP_POI3 now provides {Capability}: add the capability and an adapter ({String.Join(", ", found)})");

        }


        [TestCaseSource(nameof(AbsenceProofs))]
        public void General_proofs_of_absence(JObject Vector)
            => RunCase(Vector, TryRunAbsence);

        [TestCaseSource(nameof(ArchiveSegments))]
        public void Archive_segments_and_GDPR_redaction(JObject Vector)
            => RunCase(Vector, TryRunArchive);

        [TestCaseSource(nameof(EvidenceRecords))]
        public void Checkpoint_evidence_records(JObject Vector)
            => RunCase(Vector, TryRunEvidence);

        [TestCaseSource(nameof(EpochRecoveries))]
        public void Emergency_epoch_recoveries(JObject Vector)
            => RunCase(Vector, TryRunRecovery);

        [TestCaseSource(nameof(EvidenceChains))]
        public void Long_term_checkpoint_evidence_chains(JObject Vector)
            => RunCase(Vector, TryRunEvidenceChain);

        [TestCaseSource(nameof(TrustedArchiveSegments))]
        public void Trusted_archive_segments(JObject Vector)
            => RunCase(Vector, TryRunTrustedArchive);


        private delegate Boolean CaseRunner(JObject Case, out JObject? Actual, out String? Error);

        private static void RunCase(JObject Vector, CaseRunner Runner)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            var expected = Vector["expected"]!.Value<String>()!;
            var ok       = Runner(Vector, out var actual, out var error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(ok, Is.EqualTo(expected != "accepted"));
                return;
            }

            if (expected == "refused")
            {
                var control = Vector["control"] as JObject;
                Assert.That(control, Is.Not.Null, "Every refusal vector requires a positive control!");
                Assert.That(Runner(control!, out _, out var controlError), Is.True, $"Control must be accepted, but failed: {controlError}");
                Assert.That(ok, Is.False, "Refused vector was unexpectedly accepted!");
                VectorFiles.AssertReason(Vector, error);
                return;
            }

            Assert.That(ok, Is.True, error);
            Assert.That(CanonicalJSON.Serialize(actual!),
                        Is.EqualTo(CanonicalJSON.Serialize((JObject) Vector["result"]!)));

        }


        private static Boolean TryRunAbsence(JObject      Case,
                                             out JObject? Actual,
                                             out String?  Error)
        {

            Actual = null;
            Error  = null;

            if (!RoamingNetworkProof.TryParse(Case["proof"]!.Value<String>()!, out var proof, out Error) || proof is null)
                return false;

            var rnId       = Case["roamingNetworkId"]!.Value<String>()!;
            var childArray = Case["childArray"]!.      Value<String>()!;
            var targetIds  = ((JArray) Case["targetIds"]!).Select(t => t.Value<String>()!).ToArray();
            var path       = (Case["path"] as JArray)?.OfType<JObject>().
                                 Select(s => new AbsencePathStep(s["childArray"]!.Value<String>()!, s["id"]!.Value<String>()!)).
                                 ToArray();

            VerifiedAbsenceProof? verified;
            if (Case["expectedETag"]?.Value<String>() is String etagText)
            {
                if (!ETag.TryParse(etagText, out var expectedETag, out Error))
                    return false;
                if (!VerifiedAbsenceProof.TryVerifyAgainstETag(rnId, expectedETag, proof, path, childArray, targetIds, out verified, out Error))
                    return false;
            }
            else
            {
                if (POIJSON.Read(Case["trustAnchor"]!.Value<String>()!) is not JObject anchorObj ||
                    !RoamingNetworkTrustAnchor.TryParse(anchorObj, out var anchor, out Error) || anchor is null)
                {
                    Error ??= "Invalid trustAnchor in absence proof vector!";
                    return false;
                }

                DateTimeOffset? at = Case["at"]?.Value<String>() is String atStr
                                         ? DateTimeOffset.Parse(atStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal)
                                         : null;

                if (!VerifiedAbsenceProof.TryVerify(anchor, proof, path, childArray, targetIds, out verified, out Error, at))
                    return false;
            }

            var result = new JObject(new JProperty("trustSource", verified!.TrustSource));
            if (verified.AbsentAncestor is ProvenAncestorAbsence anc)
            {
                result["absentAncestor"] = new JObject(
                    new JProperty("stepIndex",  anc.Depth),
                    new JProperty("childArray", anc.ChildArray),
                    new JProperty("absentId",   anc.TargetId),
                    new JProperty("proofForm",  anc.ProofForm)
                );
            }

            result["resolutions"] = new JArray(verified.Resolutions.Select(r => {
                var rObj = new JObject(
                    new JProperty("targetId",  r.TargetId),
                    new JProperty("proofForm", r.ProofForm),
                    new JProperty("arraySize", r.ArraySize)
                );
                if (r.LowerBoundId is String lb)
                    rObj["lowerBoundId"] = lb;
                if (r.UpperBoundId is String ub)
                    rObj["upperBoundId"] = ub;
                return rObj;
            }));

            Actual = result;
            return true;

        }


        private static Boolean TryRunArchive(JObject      Case,
                                             out JObject? Actual,
                                             out String?  Error)
        {

            Actual = null;
            Error  = null;

            if (POIJSON.Read(Case["segment"]!.Value<String>()!) is not JObject segObj)
            {
                Error = "Archive segment must be a JSON object!";
                return false;
            }

            if (Case["redactTargets"] is JArray targetsArr)
            {
                var targets = targetsArr.OfType<JObject>().
                                  Select(t => new ArchiveRedactionTarget(t["entityType"]!.Value<String>()!, t["entityId"]!.Value<String>()!)).
                                  ToArray();
                var erasedAt = DateTimeOffset.Parse(Case["erasedAt"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
                var reason   = Case["reasonText"]?.Value<String>();

                if (!ArchiveSegmentRedactor.TryRedact(segObj, targets, erasedAt, reason, out var redacted, out Error) || redacted is null)
                    return false;

                var baseText = CanonicalJSON.Serialize(redacted["base"]!);
                foreach (var t in targets)
                {
                    if (baseText.Contains(t.EntityId, StringComparison.Ordinal))
                    {
                        Error = $"Redacted base still contains erased entity '{t.EntityId}'!";
                        return false;
                    }
                }
                segObj = redacted;
            }

            var checkpoints = new List<RoamingNetworkCheckpoint>();
            if (Case["checkpoints"] is JArray cpArr)
            {
                foreach (var item in cpArr)
                {
                    if (POIJSON.Read(item.Value<String>()!) is not JObject cpObj ||
                        !RoamingNetworkCheckpoint.TryParse(cpObj, out var cp, out Error) || cp is null)
                    {
                        Error ??= "Invalid checkpoint in archive segment vector!";
                        return false;
                    }
                    checkpoints.Add(cp);
                }
            }

            if (!ArchiveSegmentRedactor.TryVerify(segObj, checkpoints, out var verified, out Error) || verified is null)
                return false;

            Actual = new JObject(
                new JProperty("segmentNumber",                 verified.Number),
                new JProperty("baseRedacted",                  verified.BaseRedacted),
                new JProperty("redactedCommitIds",             new JArray(verified.RedactedCommitIds)),
                new JProperty("verifiedCheckpointIds",         new JArray(verified.VerifiedCheckpointIds)),
                new JProperty("archivedPriceCheckpointCount",  verified.ArchivedPriceCheckpointCount),
                new JProperty("archivedStatusCheckpointCount", verified.ArchivedStatusCheckpointCount)
            );
            return true;

        }


        private static Boolean TryRunEvidence(JObject      Case,
                                              out JObject? Actual,
                                              out String?  Error)
        {

            Actual = null;
            Error  = null;

            if (POIJSON.Read(Case["trustAnchor"]!.Value<String>()!) is not JObject anchorObj ||
                !RoamingNetworkTrustAnchor.TryParse(anchorObj, out var anchor, out Error) || anchor is null)
            {
                Error ??= "Invalid trustAnchor in evidence record vector!";
                return false;
            }

            if (POIJSON.Read(Case["operator"]!.Value<String>()!) is not JObject opObj ||
                !RoamingNetworkOperator.TryParse(opObj, out var parsedOp, out Error) || parsedOp?.KeyStatement is null)
            {
                Error ??= "Invalid operator in evidence record vector!";
                return false;
            }

            var at = DateTimeOffset.Parse(Case["at"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
            if (!RoamingNetworkTrustContext.TryCreate(anchor, parsedOp.KeyStatement, anchor.Holders.SelectMany(h => h), out var trustCtx, out Error,
                                                      OtherIdentityKeys: parsedOp.IdentityKeys, At: at) || trustCtx is null)
            {
                return false;
            }

            if (POIJSON.Read(Case["record"]!.Value<String>()!) is not JObject recObj ||
                !CheckpointEvidenceRecord.TryParse(recObj, out var record, out Error) || record is null)
            {
                return false;
            }

            CheckpointEvidenceRecord? prevRecord = null;
            if (Case["previousRecord"]?.Value<String>() is String prevText)
            {
                if (POIJSON.Read(prevText) is not JObject prevObj ||
                    !CheckpointEvidenceRecord.TryParse(prevObj, out prevRecord, out Error) || prevRecord is null)
                {
                    return false;
                }
            }

            var checkpoints = new List<RoamingNetworkCheckpoint>();
            foreach (var item in (JArray) Case["checkpoints"]!)
            {
                if (POIJSON.Read(item.Value<String>()!) is not JObject cpObj ||
                    !RoamingNetworkCheckpoint.TryParse(cpObj, out var cp, out Error) || cp is null)
                {
                    Error ??= "Invalid checkpoint in evidence record vector!";
                    return false;
                }
                checkpoints.Add(cp);
            }

            var witnesses = new List<TrustedWitness>();
            if (Case["witnesses"] is JArray wArr)
            {
                foreach (var wObj in wArr.OfType<JObject>())
                {
                    if (POIJSON.Read(wObj["key"]!.Value<String>()!) is not JObject keyObj ||
                        !POIPublicKey.TryParse(keyObj, out var pubKey, out Error) || pubKey is null)
                    {
                        Error ??= "Invalid witness key in evidence record vector!";
                        return false;
                    }
                    witnesses.Add(new TrustedWitness(wObj["witness"]!.Value<String>()!, pubKey));
                }
            }

            var revocations = (Case["revocations"] as JArray)?.
                                  OfType<JObject>().
                                  Select(r => new KeyRevocation(r["keyId"]!.Value<String>()!,
                                                                DateTimeOffset.Parse(r["invalidFrom"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal))).
                                  ToArray();

            var policy = new CheckpointEvidencePolicy(
                             RequireOperatorQuorum: Case["requireOperatorQuorum"]?.Value<Boolean>() ?? true,
                             Witnesses:             witnesses,
                             RequiredWitnesses:     Case["requiredWitnesses"]?.Value<UInt32>() ?? 0U,
                             Revocations:           revocations,
                             // The algorithms the verifier counts signatures of, its default unless the vector names them (14.13).
                             AcceptedAlgorithms:    (Case["acceptedAlgorithms"] as JArray)?.Select(algorithm => algorithm.Value<String>()!).ToArray()
                         );

            // The operator makes the trust context in any case; the verifier is given it as its target unless the vector says not.
            var targetOperator = Case["targetOperator"]?.Value<Boolean>() == false ? null : opObj;

            if (!record.TryVerify(trustCtx, targetOperator, checkpoints, policy, out var verified, out Error, prevRecord) || verified is null)
                return false;

            Actual = new JObject(
                new JProperty("recordDigest",          verified.RecordDigest),
                new JProperty("sequence",              verified.Record.Sequence),
                new JProperty("signedByHoldersCount",  verified.SignedByHolders.Length),
                new JProperty("witnessedBy",           new JArray(verified.WitnessedBy)),
                new JProperty("verifiedCheckpointIds", new JArray(verified.VerifiedCheckpointIds))
            );
            return true;

        }


        private static Boolean TryRunRecovery(JObject      Case,
                                              out JObject? Actual,
                                              out String?  Error)
        {

            Actual = null;
            Error  = null;

            if (POIJSON.Read(Case["oldAnchor"]!.Value<String>()!) is not JObject oldAnchorObj ||
                !RoamingNetworkTrustAnchor.TryParse(oldAnchorObj, out var oldAnchor, out Error) || oldAnchor is null)
            {
                Error ??= "Invalid oldAnchor in epoch recovery vector!";
                return false;
            }

            if (POIJSON.Read(Case["recovery"]!.Value<String>()!) is not JObject recObj ||
                !EpochRecovery.TryParse(recObj, out var recovery, out Error) || recovery is null)
            {
                return false;
            }

            if (POIJSON.Read(Case["anchorCheckpoint"]!.Value<String>()!) is not JObject acpObj ||
                !RoamingNetworkCheckpoint.TryParse(acpObj, out var anchorCp, out Error) || anchorCp is null)
            {
                Error ??= "Invalid anchorCheckpoint in epoch recovery vector!";
                return false;
            }

            var witnesses = new List<RecoveryTrustedWitness>();
            foreach (var wObj in ((JArray) Case["witnesses"]!).OfType<JObject>())
            {
                if (POIJSON.Read(wObj["key"]!.Value<String>()!) is not JObject keyObj ||
                    !POIPublicKey.TryParse(keyObj, out var pubKey, out Error) || pubKey is null)
                {
                    Error ??= "Invalid witness key in epoch recovery vector!";
                    return false;
                }
                witnesses.Add(new RecoveryTrustedWitness(wObj["witness"]!.Value<String>()!, pubKey, wObj["organization"]?.Value<String>()));
            }

            var oldKeys = new List<POIPublicKey>();
            foreach (var item in (JArray) Case["oldIdentityKeys"]!)
            {
                if (POIJSON.Read(item.Value<String>()!) is not JObject keyObj ||
                    !POIPublicKey.TryParse(keyObj, out var pubKey, out Error) || pubKey is null)
                {
                    Error ??= "Invalid oldIdentityKey in epoch recovery vector!";
                    return false;
                }
                oldKeys.Add(pubKey);
            }

            // The time the recovery is verified at, which a verifier must give (14.14, invariant 1)
            var at = DateTimeOffset.Parse(Case["at"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

            var policy = new EpochRecoveryPolicy(
                             Witnesses:                 witnesses,
                             OldIdentityKeys:           oldKeys,
                             RequiredAnchorWitnesses:   Case["requiredAnchorWitnesses"]!.  Value<Int32>(),
                             RequiredRecoveryWitnesses: Case["requiredRecoveryWitnesses"]!.Value<Int32>(),
                             RequiredSurvivingHolders:  Case["requiredSurvivingHolders"]!. Value<Int32>(),
                             AllowZeroSurvivingHolders: Case["allowZeroSurvivingHolders"]?.Value<Boolean>() == true,
                             At:                        at
                         );

            var anchorVer   = Case["anchorVersion"]?.  Value<String>() is String av ? (JObject) POIJSON.Read(av) : null;
            var recoveryVer = Case["recoveryVersion"]?.Value<String>() is String rv ? (JObject) POIJSON.Read(rv) : null;

            if (!recovery.TryVerify(oldAnchor, anchorCp, policy, out var verified, out Error, anchorVer, recoveryVer) || verified is null)
                return false;

            Actual = new JObject(
                new JProperty("recoveryDigest",             verified.RecoveryDigest),
                new JProperty("oldPolicyId",                verified.OldPolicyId),
                new JProperty("newPolicyId",                verified.NewPolicyId),
                new JProperty("newEpoch",                   verified.Recovery.NewEpoch.Number),
                new JProperty("anchorWitnesses",            new JArray(verified.AnchorWitnessedBy)),
                new JProperty("signedBySurvivingHolderIds", new JArray(verified.SignedBySurvivingHolderIndices)),
                new JProperty("signedByWitnesses",          new JArray(verified.SignedByWitnesses))
            );
            return true;

        }


        // Skipped while WWCP_POI3 does not provide 'evidenceChain' and 'trustedArchive' (SkipUnlessApplicable): reached only
        // where a capability is claimed without its adapter.

        private static Boolean TryRunEvidenceChain(JObject      Case,
                                                   out JObject? Actual,
                                                   out String?  Error)
        {
            Actual = null;
            Error  = null;
            Assert.Fail("WWCP_POI3 claims the capability 'evidenceChain', but this harness has no adapter of it!");
            return false;
        }

        private static Boolean TryRunTrustedArchive(JObject      Case,
                                                    out JObject? Actual,
                                                    out String?  Error)
        {
            Actual = null;
            Error  = null;
            Assert.Fail("WWCP_POI3 claims the capability 'trustedArchive', but this harness has no adapter of it!");
            return false;
        }

    }

}
