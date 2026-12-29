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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-histories.json: small histories the generator made and signed with keys whose seeds it gives, replayed step by
    /// step: what a history takes, and what it refuses - each refusal with its control, the document refused but for what
    /// the replay is about, taken in its place.
    /// </summary>
    [TestFixture]
    public class HistoriesTests
    {

        public static IEnumerable<TestCaseData> Replays()            => VectorFiles.Cases(VectorFiles.Histories, "replays");
        public static IEnumerable<TestCaseData> AnchoredSnapshots()  => VectorFiles.Cases(VectorFiles.Histories, "anchoredSnapshots");
        public static IEnumerable<TestCaseData> HeadSelections()     => VectorFiles.Cases(VectorFiles.Histories, "headSelections");


        [Test]
        public void VectorsAreLoaded()
        {
            Assert.That(Replays().Count(),            Is.GreaterThanOrEqualTo(300));
            Assert.That(AnchoredSnapshots().Count(),  Is.GreaterThanOrEqualTo(1));
            Assert.That(HeadSelections().Count(),     Is.GreaterThanOrEqualTo(8));
        }


        private static readonly Dictionary<String, JObject>                                           historiesById     = ((JArray) VectorFiles.Histories["histories"]!).Cast<JObject>().ToDictionary(item => item["id"]!.Value<String>()!, StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<String, JToken>                                  parsedDocuments   = new(StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<String, (RoamingNetwork Network, RoamingNetworkCommit Commit)> prefixSnapshots = new(StringComparer.Ordinal);
        private static readonly ConcurrentDictionary<String, String?>                                 controlErrors     = new(StringComparer.Ordinal);

        private static JToken HistoryDocument(String HistoryId, String Name)
            => parsedDocuments.GetOrAdd($"{HistoryId}\0{Name}", _ => POIJSON.Read(historiesById[HistoryId]["documents"]![Name]!.Value<String>()!));

        private static Boolean IsLinearAppendPrefix(String HistoryId, JObject[] Steps)
        {

            if (Steps.Length == 0 || Steps[0]["op"]?.Value<String>() != "fromSnapshot")
                return false;

            var snapDoc = HistoryDocument(HistoryId, Steps[0]["document"]!.Value<String>()!) as JObject;
            var prevId  = snapDoc?["commit"]?["@id"]?.Value<String>();
            if (prevId is null)
                return false;

            for (var i = 1; i < Steps.Length; i++)
            {
                var op = Steps[i]["op"]?.Value<String>();
                if (op == "expectHead")
                    continue;
                if (op != "append")
                    return false;

                if (HistoryDocument(HistoryId, Steps[i]["document"]!.Value<String>()!) is not JObject commitDoc)
                    return false;

                if (commitDoc["parentIds"] is not JArray parents ||
                    parents.Count != 1                           ||
                    parents[0]?.Value<String>() != prevId)
                {
                    return false;
                }

                prevId = commitDoc["@id"]?.Value<String>();
                if (prevId is null)
                    return false;
            }

            return true;

        }

        private static String PrefixKey(String HistoryId, String[]? Roles, IEnumerable<JObject> Steps)
            => $"{HistoryId}\0{(Roles is null ? "" : String.Join(',', Roles))}\0{String.Join('\0', Steps.Select(step => step.ToString(Newtonsoft.Json.Formatting.None)))}";

        private static Boolean TryPrefixSnapshot(String HistoryId, JObject[] Steps, String[]? Roles, out (RoamingNetwork Network, RoamingNetworkCommit Commit) Snapshot, out String? Error)
        {

            var key = PrefixKey(HistoryId, Roles, Steps);

            if (prefixSnapshots.TryGetValue(key, out Snapshot))
            {
                Error = null;
                return true;
            }

            RoamingNetworkHistory? history = null;

            if (Steps.Length == 1)
            {
                var step = Steps[0];
                if (!Replay.TryStep(ref history, step, s => HistoryDocument(HistoryId, s["document"]!.Value<String>()!), out Error, Roles))
                {
                    Error = $"{step["op"]} {step["document"]}: {Error}";
                    return false;
                }
            }
            else
            {
                if (!TryFromPrefix(HistoryId, Steps[..^1], Roles, out history, out Error))
                    return false;

                var last = Steps[^1];
                if (!Replay.TryStep(ref history, last, s => HistoryDocument(HistoryId, s["document"]!.Value<String>()!), out Error, Roles))
                {
                    Error = $"{last["op"]} {last["document"]}: {Error}";
                    return false;
                }
            }

            Snapshot = (history!.Head.RoamingNetwork, history.Head.Commit);
            prefixSnapshots[key] = Snapshot;
            Error = null;
            return true;

        }

        private static Boolean TryFromPrefix(String HistoryId, JObject[] Steps, String[]? Roles, out RoamingNetworkHistory? History, out String? Error)
        {

            if (Steps.Length == 0)
            {
                History = null;
                Error   = null;
                return true;
            }

            if (!IsLinearAppendPrefix(HistoryId, Steps))
                return TrySteps(HistoryId, Steps, Roles, out History, out Error);

            if (!TryPrefixSnapshot(HistoryId, Steps, Roles, out var snapshot, out Error))
            {
                History = null;
                return false;
            }

            return RoamingNetworkHistory.TryFromSnapshot(snapshot.Network, snapshot.Commit, out History, out Error);

        }

        /// <summary>
        /// Take the given steps one after the other: the history after the last one taken, and whether every step was taken.
        /// </summary>
        private static Boolean TrySteps(String HistoryId, IEnumerable<JObject> Steps, String[]? Roles, out RoamingNetworkHistory? History, out String? Error)
        {

            History = null;
            Error   = null;

            foreach (var step in Steps)
                if (!Replay.TryStep(ref History, step, s => HistoryDocument(HistoryId, s["document"]!.Value<String>()!), out Error, Roles))
                {
                    Error = $"{step["op"]} {step["document"]}: {Error}";
                    return false;
                }

            return true;

        }


        [TestCaseSource(nameof(Replays))]
        public void A_history_takes_and_refuses(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            // The replay checks the content; who may sign commits and checkpoints is the verifier's business, not its.
            Assert.That(Vector["commitAndCheckpointSignatures"]?.Value<String>(), Is.EqualTo("unchecked"), "A replay of another kind is not known to this harness");

            var historyId = Vector["history"]!.Value<String>()!;
            var roles     = Vector["requiredSignatureRoles"] is JArray ? VectorFiles.Strings(Vector, "requiredSignatureRoles") : null;
            var steps     = ((JArray) Vector["steps"]!).Cast<JObject>().ToArray();
            String? error;

            if (Vector["expected"]!.Value<String>() == "accepted")
            {
                var ok = IsLinearAppendPrefix(historyId, steps)
                             ? TryPrefixSnapshot(historyId, steps, roles, out _, out error)
                             : TrySteps(historyId, steps, roles, out _, out error);
                Assert.That(ok, Is.True, error);
                return;
            }

            var before   = steps[..^1];
            var last     = steps[^1];
            var control  = (JObject) last.DeepClone();
            // The control the name of a document in place of the refused one, or the fields of the step it gives otherwise,
            // e.g. a checkpoint and the price statements it names (12.3).
            switch (Vector["control"] ?? throw new InvalidOperationException($"The refusal {Vector["id"]} names no control!"))
            {
                case JObject fields:
                    foreach (var field in fields.Properties())
                        control[field.Name] = field.Value.DeepClone();
                    break;
                case var document:
                    control["document"] = document;
                    break;
            }

            // The control: in place of the refused document, the one refused but for what the replay is about is taken
            // (memoized across refusals sharing the same prefix and control document).
            var controlKey   = PrefixKey(historyId, roles, [ .. before, control ]);
            var controlError = controlErrors.GetOrAdd(controlKey, _ => {
                if (!TryFromPrefix(historyId, before, roles, out var controlHistory, out var err))
                    return err ?? "Prefix refused!";
                return Replay.TryStep(ref controlHistory, control, s => HistoryDocument(historyId, s["document"]!.Value<String>()!), out err, roles)
                           ? null
                           : $"{control["op"]} {control["document"]}: {err}";
            });
            Assert.That(controlError, Is.Null, () => $"The control is refused: {controlError}");

            Assert.That(TryFromPrefix(historyId, before, roles, out var history, out error), Is.True, error);
            var taken = Replay.TryStep(ref history, last, s => HistoryDocument(historyId, s["document"]!.Value<String>()!), out error, roles);
            if (!taken)
                error = $"{last["op"]} {last["document"]}: {error}";

            if (VectorFiles.Deviates(Vector))
            {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                Assert.That(taken, Is.True, () => $"The known deviation is gone ({error}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            Assert.That(taken, Is.False, $"{Vector["description"]} - taken, but must be refused ({Vector["basis"]})");

            // Refused for what the vector is about, where it names it.
            VectorFiles.AssertReason(Vector, error);

            TestContext.Out.WriteLine($"Refused: {error}");

        }


        /// <summary>
        /// Start a history from the snapshot of the head or of a checkpoint the given case names, as RoamingNetworkPeer
        /// starts from another server (SPECIFICATION.md, section 10.5, Anchored): only anchored in the trust anchor it names,
        /// at the time it names.
        /// </summary>
        private static Boolean TryStartAnchored(JObject Vector, JObject Case, out String? Error)
        {

            var historyId = Vector["history"]!.Value<String>()!;
            var snapshot  = (JObject) HistoryDocument(historyId, Case["document"]!.Value<String>()!);
            var at        = HistoryTests.Time(Case["at"]!.Value<String>()!);

            if (!RoamingNetworkTrustAnchor.TryParse((JObject) POIJSON.Read(Case["trustAnchor"]!.Value<String>()!), out var trustAnchor, out Error))
                return false;

            return Vector["snapshot"]!.Value<String>() switch {

                       // Its head attested by the attestations it carries, as the roaming network operator attested it.
                       "head"        => RoamingNetworkHistory.TryFromAnchoredSnapshot          (snapshot, trustAnchor, out _, out Error, At: at),

                       // Its checkpoint signed by the roaming network operator as the trust anchor requires.
                       "checkpoint"  => RoamingNetworkHistory.TryFromAnchoredCheckpointSnapshot(snapshot, trustAnchor, out _, out Error, VerifyCheckpointSignature: (_, _) => true, At: at),

                       _             => throw new InvalidOperationException($"A snapshot of a '{Vector["snapshot"]}' is not known to this harness: the vector files are newer than the harness!")

                   };

        }


        [TestCaseSource(nameof(AnchoredSnapshots))]
        public void A_snapshot_anchored_in_the_trust_anchor(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            // What anchors the history is checked against the trust anchor; the other signatures are the verifier's business.
            Assert.That(Vector["commitAndCheckpointSignatures"]?.Value<String>(), Is.EqualTo("unchecked"), "A snapshot of another kind is not known to this harness");

            String? error;

            if (Vector["expected"]!.Value<String>() == "accepted")
            {
                Assert.That(TryStartAnchored(Vector, Vector, out error), Is.True, error);
                return;
            }

            // The control: the snapshot, the trust anchor and the time, what the vector is about given otherwise, taken.
            var control = (JObject) (Vector["control"] ?? throw new InvalidOperationException($"The refusal {Vector["id"]} names no control!"));
            Assert.That(TryStartAnchored(Vector, control, out error), Is.True, () => $"The control is refused: {error}");

            var taken = TryStartAnchored(Vector, Vector, out error);

            if (VectorFiles.Deviates(Vector))
            {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                Assert.That(taken, Is.True, () => $"The known deviation is gone ({error}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            Assert.That(taken, Is.False, $"{Vector["description"]} - taken, but must be refused ({Vector["basis"]})");

            // Refused for what the vector is about, where it names it.
            VectorFiles.AssertReason(Vector, error);

            TestContext.Out.WriteLine($"Refused: {error}");

        }


        /// <summary>
        /// The history of the root, commits, checkpoints and attestations the given head selection names, or why the first of
        /// them not taken is refused.
        /// </summary>
        /// <remarks>
        /// Commit, checkpoint and attestation signatures are taken unchecked, as selectCanonicalHead of WWCP_POI.TS takes
        /// them: what counts for the quorum is checked by the head selection itself, against the keys of the roaming network
        /// operator of the version (IsCommitOperatorQuorumBacked). So a signature that does not verify reaches it, and the
        /// forged vectors hold it to leaving such one out; a verifier refusing it here would hide that.
        /// </remarks>
        private static Boolean TryHeadSelectionHistory(JObject                     Vector,
                                                       out RoamingNetworkHistory?  History,
                                                       out String?                 Error)
        {

            var historyId = Vector["history"]!.Value<String>()!;

            if (!RoamingNetworkHistory.TryFromSnapshot((JObject) HistoryDocument(historyId, Vector["root"]!.Value<String>()!), out History, out Error))
                return false;

            foreach (var name in VectorFiles.Strings(Vector, "commits"))
                if (!RoamingNetworkCommit.TryParse((JObject) HistoryDocument(historyId, name), out var commit, out Error) ||
                    !History.TryAppend(commit, out Error, VerifyCommitSignature: (_, _, _) => true))
                {
                    return false;
                }

            foreach (var name in VectorFiles.Strings(Vector, "checkpoints"))
                if (!RoamingNetworkCheckpoint.TryParse((JObject) HistoryDocument(historyId, name), out var checkpoint, out Error) ||
                    !History.TryAddCheckpoint(checkpoint, out Error, VerifyCheckpointSignature: (_, _) => true))
                {
                    return false;
                }

            if (Vector["attestations"]?.Value<String>() is String attestationsName)
                foreach (var attestationJSON in ((JArray) HistoryDocument(historyId, attestationsName)).Cast<JObject>())
                    if (!RoamingNetworkAttestation.TryParse(attestationJSON, out var attestation, out Error) ||
                        !History.TryAddAttestation(attestation, _ => true, out Error, At: attestation.SignedAt))
                    {
                        return false;
                    }

            Error = null;
            return true;

        }


        [TestCaseSource(nameof(HeadSelections))]
        public void Quorum_anchored_head_selection_picks_the_canonical_head(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            if (Vector["expected"]!.Value<String>() == "refused")
            {

                // The control: the same head selection, what the vector is about given otherwise, is taken.
                var control = (JObject) Vector.DeepClone();
                foreach (var field in ((JObject) (Vector["control"] ?? throw new InvalidOperationException($"The refusal {Vector["id"]} names no control!"))).Properties())
                    control[field.Name] = field.Value.DeepClone();
                Assert.That(TryHeadSelectionHistory(control, out _, out var controlError), Is.True, () => $"The control is refused: {controlError}");

                var taken = TryHeadSelectionHistory(Vector, out _, out var refusal);

                if (VectorFiles.Deviates(Vector))
                {
                    // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                    Assert.That(taken, Is.True, () => $"The known deviation is gone ({refusal}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                    return;
                }

                Assert.That(taken, Is.False, $"{Vector["description"]} - taken, but must be refused ({Vector["basis"]})");

                // Refused for what the vector is about, where it names it.
                VectorFiles.AssertReason(Vector, refusal);

                TestContext.Out.WriteLine($"Refused: {refusal}");
                return;

            }

            var at = HistoryTests.Time(Vector["at"]!.Value<String>()!);

            Assert.That(TryHeadSelectionHistory(Vector, out var history, out var error), Is.True, error);

            history!.ReevaluateHead(at);

            var expected         = (JObject) Vector["result"]!;
            var expectedHeadId   = expected["headCommitId"]!.Value<String>()!;
            var expectedHeadRev  = (UInt64) expected["headRevision"]!.Value<Int64>();
            var expectedHeadQRev = expected["headQuorumAnchoredRevision"]?.Type == JTokenType.Integer
                                       ? expected["headQuorumAnchoredRevision"]!.Value<Int64>()
                                       : (Int64?) null;

            Assert.That(history.Head.Commit.Id.ToString(),                   Is.EqualTo(expectedHeadId));
            Assert.That(history.Head.Commit.Revision,                        Is.EqualTo(expectedHeadRev));
            Assert.That(history.QuorumAnchoredRevision(history.Head.Commit.Id, at), Is.EqualTo(expectedHeadQRev));

            var expectedTips = ((JArray) expected["tips"]!).Cast<JObject>().ToArray();
            var actualTips   = history.Tips;

            Assert.That(actualTips.Count, Is.EqualTo(expectedTips.Length));

            for (var i = 0; i < expectedTips.Length; i++)
            {
                var expTip    = expectedTips[i];
                var expTipId  = expTip["commitId"]!.Value<String>()!;
                var expTipRev = (UInt64) expTip["revision"]!.Value<Int64>();
                var expTipQ   = expTip["quorumAnchoredRevision"]?.Type == JTokenType.Integer
                                    ? expTip["quorumAnchoredRevision"]!.Value<Int64>()
                                    : (Int64?) null;

                var actTip    = actualTips[i];
                Assert.That(actTip.Commit.Id.ToString(), Is.EqualTo(expTipId));
                Assert.That(actTip.Commit.Revision, Is.EqualTo(expTipRev));
                Assert.That(history.QuorumAnchoredRevision(actTip.Commit.Id, at), Is.EqualTo(expTipQ));
            }

        }

    }

}
