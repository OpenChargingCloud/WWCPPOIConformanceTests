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
    /// chains and trusted archive segments (P9 and P10 of the parity decisions of WWCP_POI.TS 0.8.0, in WWCP_POI3 since
    /// WWCP_POI `aa474ac`): their vectors require the capabilities 'evidenceChain' and 'trustedArchive'.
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

            if (VectorFiles.Deviates(Vector))
            {

                // A known deviation is pinned: the day it is gone, this turns red and the marker is removed in the generator.
                // Ended by an exception, or taken with another result, is a deviation as well.
                String? found;
                Boolean asExpected;
                try
                {
                    var taken   = Runner(Vector, out var result, out found);
                    asExpected  = taken == (expected == "accepted") &&
                                  (!taken || CanonicalJSON.Serialize(result!) == CanonicalJSON.Serialize((JObject) Vector["result"]!));
                }
                catch (Exception exception)
                {
                    found       = exception.Message;
                    asExpected  = false;
                }

                TestContext.Out.WriteLine($"known deviation: {found ?? "taken"}");
                Assert.That(asExpected, Is.False, () => $"The known deviation is gone ({found ?? "taken"}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;

            }

            var ok       = Runner(Vector, out var actual, out var error);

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

                if (Case["redactedStatements"]?.Value<String>() is String expectedStatements)
                {
                    var statements = CanonicalJSON.Serialize(new JObject(
                                         new JProperty("checkpointPriceStatements",   redacted["checkpointPriceStatements"]),
                                         new JProperty("checkpointStatusStatements",  redacted["checkpointStatusStatements"])
                                     ));
                    if (statements != expectedStatements)
                    {
                        Error = "The archived statements of the redacted segment are not the expected ones!";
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


        // The trust context of a case of the long-term evidence: every identity key of its trust anchor trusted, at its time,
        // the operator of the case the operator of every checkpoint and record (as trustContextOf of the TS harness).
        private static Boolean TryTrustOf(JObject                                     Case,
                                          out RoamingNetworkTrustContext?             Context,
                                          out JObject?                                Operator,
                                          out String?                                 Error)
        {

            Context   = null;
            Operator  = null;
            Error     = null;

            if (POIJSON.Read(Case["trustAnchor"]!.Value<String>()!) is not JObject anchorObj ||
                !RoamingNetworkTrustAnchor.TryParse(anchorObj, out var anchor, out Error) || anchor is null)
            {
                Error ??= "Invalid trustAnchor in the vector!";
                return false;
            }

            if (POIJSON.Read(Case["operator"]!.Value<String>()!) is not JObject opObj ||
                !RoamingNetworkOperator.TryParse(opObj, out var parsedOp, out Error) || parsedOp?.KeyStatement is null)
            {
                Error ??= "Invalid operator in the vector!";
                return false;
            }

            var at = DateTimeOffset.Parse(Case["at"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
            if (!RoamingNetworkTrustContext.TryCreate(anchor, parsedOp.KeyStatement, anchor.Keys, out Context, out Error,
                                                      OtherIdentityKeys: parsedOp.IdentityKeys, At: at) || Context is null)
            {
                return false;
            }

            Operator = opObj;
            return true;

        }

        // Witnesses as the vectors give them, their keys as JSON text, made the JSON a policy of WWCP_POI3 reads.
        private static JArray WitnessesOf(JToken? Witnesses)
            => new (((Witnesses as JArray) ?? []).OfType<JObject>().Select(witness => new JObject(
                       new JProperty("witness", witness["witness"]!.Value<String>()),
                       new JProperty("key",     POIJSON.Read(witness["key"]!.Value<String>()!)))));

        private static Boolean TryRunEvidenceChain(JObject      Case,
                                                   out JObject? Actual,
                                                   out String?  Error)
        {

            Actual = null;

            if (!TryTrustOf(Case, out var trust, out var op, out Error))
                return false;

            var policyJSON = (JObject) Case["policy"]!.DeepClone();
            if (policyJSON["witnesses"] is not null)
                policyJSON["witnesses"] = WitnessesOf(policyJSON["witnesses"]);

            if (!EvidenceChainPolicy.TryParse(policyJSON, out var policy, out Error))
                return false;

            var checkpoints  = ((JArray) Case["checkpoints"]!).Select(text => new ArchiveCheckpointEvidence(POIJSON.Read(text.Value<String>()!), op)).ToArray();
            var chain        = ((JArray) Case["chain"]!).      Select(text => new EvidenceChainEntry       (POIJSON.Read(text.Value<String>()!), op)).ToArray();
            var observations = ((JArray) Case["observations"]!).OfType<JObject>().
                                   Select(observation => new EvidenceObservation(DateTimeOffset.Parse(observation["observedAt"]!.Value<String>()!, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal),
                                                                                 observation["fullRecordSHA512"]!.Value<String>()!)).ToArray();

            if (!CheckpointEvidenceChain.TryVerify(trust!, checkpoints, chain, observations, policy, out var verified, out Error))
                return false;

            Actual = verified.ToJSON();
            return true;

        }

        // The keys of a verified trusted archive segment the vectors give (WWCP_POI3 gives more, its commits and revisions).
        private static readonly String[] TrustedArchiveKeys = [ "segmentNumber", "baseRedacted", "redactedCommitIds", "verifiedCheckpointIds",
                                                                 "archivedPriceCheckpointCount", "archivedStatusCheckpointCount", "priceCoverage",
                                                                 "statusCoverage", "uncoveredCommitIds", "authorities" ];

        private static Boolean TryRunTrustedArchive(JObject      Case,
                                                    out JObject? Actual,
                                                    out String?  Error)
        {

            Actual = null;

            if (!TryTrustOf(Case, out var trust, out var op, out Error))
                return false;

            var policyJSON = new JObject(new JProperty("witnesses",         WitnessesOf(Case["witnesses"])),
                                         new JProperty("requiredWitnesses", Case["requiredWitnesses"]?.Value<Int64>() ?? 0));
            if (Case["revocations"] is JToken revocations)
                policyJSON["revocations"] = revocations.DeepClone();

            if (!TrustedArchivePolicy.TryParse(policyJSON, out var policy, out Error))
                return false;

            if (POIJSON.Read(Case["segment"]!.Value<String>()!) is not JObject segment)
            {
                Error = "Invalid segment in the vector!";
                return false;
            }

            var evidence = ((JArray) Case["evidence"]!).Select(text => new ArchiveCheckpointEvidence(POIJSON.Read(text.Value<String>()!), op)).ToArray();

            if (!TrustedArchiveSegment.TryVerify(trust!, segment, evidence, policy, out var verified, out Error))
                return false;

            var json = verified.ToJSON();
            Actual = new JObject(TrustedArchiveKeys.Select(key => new JProperty(key, json[key] ?? throw new InvalidOperationException($"WWCP_POI3 gives no '{key}' of a trusted archive segment!"))));
            return true;

        }

    }

}
