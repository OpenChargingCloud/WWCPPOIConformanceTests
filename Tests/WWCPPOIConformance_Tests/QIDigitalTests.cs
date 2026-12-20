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
using System.Collections.Immutable;
using System.Globalization;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using NUnit.Framework;

#endregion

namespace cloud.charging.open.protocols.WWCP.POI.Conformance.tests
{

    /// <summary>
    /// poi-qidigital.json: the QI-Digital documents example A14 published in the frozen run, the papers of the meter of
    /// DE*GEF*E2*1, checked as example A14 checks them: each against QA, the declaration against the certificates it
    /// names, the certificates covering a meter - and refused, each refusal with its control.
    /// </summary>
    [TestFixture]
    public class QIDigitalTests
    {

        public static IEnumerable<TestCaseData> Vectors()  => VectorFiles.Cases(VectorFiles.QIDigital, "vectors");
        public static IEnumerable<TestCaseData> Bundles()  => VectorFiles.Cases(VectorFiles.QIDigital, "bundles");


        [Test]
        public void VectorsAreLoaded()
        {
            Assert.That(Vectors().Count(), Is.GreaterThanOrEqualTo(1));
        }


        [Test]
        public void BundlesAreLoaded()
        {
            Assert.That(Bundles().Count(), Is.GreaterThanOrEqualTo(12));
        }


        /// <summary>
        /// A document of a case: of the run with a JSON patch, or given as JSON text, read as POI reads JSON.
        /// </summary>
        private static JObject DocumentOf(JObject Reference)
            => (JObject) (Reference["text"] is JToken text
                              ? POIJSON.Read(text.Value<String>()!)
                              : VectorFiles.Patched(Reference));

        /// <summary>
        /// The roaming network of a case, which must read: it is no document under test.
        /// </summary>
        /// <summary>
        /// The text of a document as it is given: as text, or the file of the frozen run byte for byte (an XML calibration
        /// certificate of the PTB, whose digest is the one of its bytes).
        /// </summary>
        private static String TextOf(JObject Reference)

            => Reference["text"] is JToken text
                   ? text.Value<String>()!
                   : VectorFiles.RunText(Reference["file"]!.Value<String>()!);


        private static RoamingNetwork NetworkOf(JObject Case)
            => RoamingNetwork.TryParse(DocumentOf((JObject) Case["network"]!), out var network, out var error)
                   ? network
                   : throw new InvalidOperationException($"The roaming network of the case does not read: {error}");

        /// <summary>
        /// The certificate of conformity a declaration is checked against, which must read: it is no document under test.
        /// </summary>
        private static DigitalCertificateOfConformity CertificateOf(JObject Case)
            => DigitalCertificateOfConformity.TryParse(DocumentOf((JObject) Case["certificate"]!), out var certificate, out var error)
                   ? certificate
                   : throw new InvalidOperationException($"The certificate of conformity of the case does not read: {error}");

        /// <summary>
        /// The energy meter of the EVSE a case names, as its roaming network names it at runtime, as a QI-Digital item.
        /// </summary>
        private static QIDigitalItem MeterOf(JObject Case)
        {

            var network = NetworkOf(Case);

            if (!network.TryGetChargingStationOperatorById(ChargingStationOperator_Id.Parse(Case["chargingStationOperatorId"]!.Value<String>()!), out var chargingStationOperator) ||
                !chargingStationOperator.TryGetEffectiveEVSE(EVSE_Id.Parse(Case["evseId"]!.Value<String>()!), out var evse) ||
                 evse.EnergyMeter is null)
            {
                throw new InvalidOperationException($"The roaming network of the case has no energy meter of the EVSE '{Case["evseId"]}'!");
            }

            return QIDigitalItem.Of(evse.EnergyMeter);

        }


        /// <summary>
        /// Check the document of the given case as the vector says (SPECIFICATION.md does not hold the QI-Digital
        /// documents; example A14 and WWCP_POI3/RoamingNetwork/QIDigital do): read, then verified against the roaming
        /// network at the time of the case, checked against the certificate of the case, or covering the meter of the case.
        /// </summary>
        private static Boolean TryCheck(JObject Vector, JObject Case, out String? Error)
        {

            var kind      = Vector["kind"]!. Value<String>();
            var check     = Vector["check"]!.Value<String>();

            // The calibration certificate of the PTB as XML (concepts/QIDigital.md 3.4): a text, read as it is given.
            if (kind == "ptbCalibrationCertificate")
                return check == "verify"
                           ? PTBCalibrationCertificate.TryParse(TextOf((JObject) Case["document"]!), out var ptbCertificate, out Error) &&
                             ptbCertificate.TryVerify(NetworkOf(Case), out Error, HistoryTests.Time(Case["at"]!.Value<String>()!))
                           : throw new InvalidOperationException($"An XML calibration certificate is not checked by '{check}' in this harness: the vector files are newer than the harness!");
            JObject document;

            // Read as POI reads JSON: a text it refuses (a number no decimal holds as written) is refused by the check.
            try
            {
                document = DocumentOf((JObject) Case["document"]!);
            }
            catch (JsonReaderException e)
            {
                Error = e.Message;
                return false;
            }

            switch (check)
            {

                case "verify":
                    var network  = NetworkOf(Case);
                    var at       = HistoryTests.Time(Case["at"]!.Value<String>()!);
                    return kind switch {
                               "certificateOfConformity"  => DigitalCertificateOfConformity.TryParse(document, out var certificate, out Error) && certificate.TryVerify(network, out Error, at),
                               "declarationOfConformity"  => DigitalDeclarationOfConformity.TryParse(document, out var declaration, out Error) && declaration.TryVerify(network, out Error, at),
                               "calibrationCertificate"   => DigitalCalibrationCertificate. TryParse(document, out var calibration, out Error) && calibration.TryVerify(network, out Error, at),
                               _                          => throw new InvalidOperationException($"A QI-Digital document of the kind '{kind}' is not known to this harness: the vector files are newer than the harness!")
                           };

                // The declaration against a certificate it names: no signature is looked at, the certificate's own check
                // tells whether it is valid.
                case "certificate":
                    return DigitalDeclarationOfConformity.TryParse(document, out var named, out Error) &&
                           named.TryVerify(CertificateOf(Case), out Error);

                case "cover":
                    return DigitalCertificateOfConformity.TryParse(document, out var covering, out Error) &&
                           covering.TryCover(MeterOf(Case), out Error);

                default:
                    throw new InvalidOperationException($"The QI-Digital check '{check}' is not known to this harness: the vector files are newer than the harness!");

            }

        }


        private static readonly ConcurrentDictionary<String, String?> controlErrors = new(StringComparer.Ordinal);


        [TestCaseSource(nameof(Vectors))]
        public void A_QI_Digital_document_checked_as_example_A14_checks_it(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            String? error;

            if (Vector["expected"]!.Value<String>() == "accepted")
            {
                Assert.That(TryCheck(Vector, Vector, out error), Is.True, error);
                return;
            }

            // The control: the same check of the documents of the run, against QA as published, taken (memoized across vectors sharing it).
            var control      = (JObject) (Vector["control"] ?? throw new InvalidOperationException($"The refusal {Vector["id"]} names no control!"));
            var controlKey   = $"{Vector["kind"]}\0{Vector["check"]}\0{control.ToString(Newtonsoft.Json.Formatting.None)}";
            var controlError = controlErrors.GetOrAdd(controlKey, _ => TryCheck(Vector, control, out var err) ? null : err ?? "Refused!");
            Assert.That(controlError, Is.Null, () => $"The control is refused: {controlError}");

            var taken = TryCheck(Vector, Vector, out error);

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


        private static readonly ConcurrentDictionary<String, String?> bundleControlErrors = new(StringComparer.Ordinal);


        private static QIDigitalBundlePolicy BundlePolicyOf(JObject Case)
        {

            if (Case["policy"] is not JObject p)
                return new QIDigitalBundlePolicy();

            Func<String, DateTimeOffset, Boolean>? isRevoked = null;
            if (p["revokedKeyIds"] is JArray rk)
            {
                var set   = new HashSet<String>(rk.Select(item => item.Value<String>()!), StringComparer.Ordinal);
                isRevoked = (keyId, _) => set.Contains(keyId);
            }

            return new QIDigitalBundlePolicy(
                       RequireTypeExamination:                 p["requireTypeExamination"]?.Value<Boolean>()                 ?? false,
                       RequireQualitySystemApproval:           p["requireQualitySystemApproval"]?.Value<Boolean>()           ?? false,
                       RequireDeclarationOfConformity:         p["requireDeclarationOfConformity"]?.Value<Boolean>()         ?? false,
                       RequireCalibrationCertificate:          p["requireCalibrationCertificate"]?.Value<Boolean>()          ?? false,
                       RequireCompleteDeclarationCertificates: p["requireCompleteDeclarationCertificates"]?.Value<Boolean>() ?? true,
                       RequirePassingCalibration:              p["requirePassingCalibration"]?.Value<Boolean>()              ?? true,
                       RequireNotDueForRecalibration:          p["requireNotDueForRecalibration"]?.Value<Boolean>()          ?? true,
                       RequireAccreditedCalibration:           p["requireAccreditedCalibration"]?.Value<Boolean>()           ?? true,
                       IsRevoked:                              isRevoked
                   );

        }


        private static Boolean TryCheckBundle(JObject                                       Case,
                                              out VerifiedQIDigitalBundle?                  Bundle,
                                              out ImmutableArray<ConformityAssessmentBody_Id> RequiredBodyIds,
                                              out ImmutableArray<CalibrationLaboratory_Id>  RequiredLaboratoryIds,
                                              out String?                                   Error)
        {

            var documents         = ((JArray) Case["documents"]!).Select(item => DocumentOf((JObject) item)).ToList();
            var xmlDocuments      = ((JArray?) Case["xmlDocuments"] ?? []).Select(item => TextOf((JObject) item)).ToList();
            RequiredBodyIds       = VerifiedQIDigitalBundle.RequiredConformityAssessmentBodyIds(documents);
            RequiredLaboratoryIds = VerifiedQIDigitalBundle.RequiredCalibrationLaboratoryIds(documents, xmlDocuments);
            var policy      = BundlePolicyOf(Case);
            var at          = HistoryTests.Time(Case["at"]!.Value<String>()!);

            MeasurementKeySource? meterSource = null;
            if (Case["meterSource"]?.Value<String>() is String msText)
            {
                if (!MeasurementKeySourceExtensions.TryParse(msText, out var parsedMs))
                {
                    Bundle = null;
                    Error  = $"Unsupported measurement-key source '{msText}'!";
                    return false;
                }
                meterSource = parsedMs;
            }

            if (Case["network"] is not null)
                return VerifiedQIDigitalBundle.TryVerify(
                           NetworkOf(Case),
                           documents,
                           out Bundle,
                           out Error,
                           at,
                           Case["chargingStationOperatorId"]?.Value<String>(),
                           Case["chargingStationId"]?.Value<String>(),
                           Case["evseId"]?.Value<String>(),
                           meterSource,
                           Case["meterId"]?.Value<String>(),
                           policy,
                           xmlDocuments
                       );

            if (!RoamingNetworkTrustAnchor.TryParse((JObject) POIJSON.Read(Case["trustAnchor"]!.Value<String>()!), out var anchor, out Error) ||
                !RoamingNetworkProof.TryParse((JObject) POIJSON.Read(Case["stationProof"]!.Value<String>()!), out var proof, out Error))
            {
                Bundle = null;
                return false;
            }

            return VerifiedQIDigitalBundle.TryVerify(
                       anchor,
                       proof,
                       documents,
                       out Bundle,
                       out Error,
                       at,
                       Case["chargingStationId"]?.Value<String>(),
                       Case["evseId"]?.Value<String>(),
                       meterSource,
                       Case["meterId"]?.Value<String>(),
                       policy,
                       xmlDocuments
                   );

        }


        [TestCaseSource(nameof(Bundles))]
        public void A_QI_Digital_bundle_checked_against_network_or_station_proof(JObject Vector)
        {

            VectorFiles.SkipUnlessApplicable(Vector);

            String? error;

            if (Vector["expected"]!.Value<String>() == "accepted")
            {
                Assert.That(TryCheckBundle(Vector, out var bundle, out var requiredBodyIds, out var requiredLaboratoryIds, out error), Is.True, error);
                var expected = (JObject) Vector["result"]!;
                using (Assert.EnterMultipleScope())
                {
                    Assert.That(bundle!.TrustSource.ToText(),     Is.EqualTo(expected["trustSource"]!.Value<String>()));
                    Assert.That(bundle.ComplianceLevel.ToText(),  Is.EqualTo(expected["complianceLevel"]!.Value<String>()));
                    Assert.That(bundle.TargetItem?.Type,          Is.EqualTo(expected["targetItemType"]!.Value<String>()));
                    Assert.That(bundle.TargetItem?.Id,            Is.EqualTo(expected["targetItemId"]!.Value<String>()));
                    Assert.That(bundle.ValidUntil?.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture),
                                                                  Is.EqualTo(expected["validUntil"]?.Value<String>()));
                    Assert.That(bundle.Documents.Select(d => d.Id).ToArray(),
                                                                  Is.EqualTo(((JArray) expected["documentIds"]!).Select(x => x.Value<String>()!).ToArray()));
                    Assert.That(requiredBodyIds.Select(id => id.ToString()).ToArray(),
                                                                  Is.EqualTo(((JArray) expected["requiredBodyIds"]!).Select(x => x.Value<String>()!).ToArray()));
                    Assert.That(requiredLaboratoryIds.Select(id => id.ToString()).ToArray(),
                                                                  Is.EqualTo(((JArray) expected["requiredLaboratoryIds"]!).Select(x => x.Value<String>()!).ToArray()));
                }
                return;
            }

            var control      = (JObject) (Vector["control"] ?? throw new InvalidOperationException($"The bundle refusal {Vector["id"]} names no control!"));
            var controlKey   = control.ToString(Newtonsoft.Json.Formatting.None);
            var controlError = bundleControlErrors.GetOrAdd(controlKey, key => TryCheckBundle(control, out _, out _, out _, out var err) ? null : err ?? "Refused!");
            Assert.That(controlError, Is.Null, () => $"The bundle control is refused: {controlError}");

            var taken = TryCheckBundle(Vector, out _, out _, out _, out error);

            if (VectorFiles.Deviates(Vector))
            {
                Assert.That(taken, Is.True, () => $"The known deviation is gone ({error}): remove the knownDeviations marker of the vector in tools/generate-test-vectors.mjs!");
                return;
            }

            Assert.That(taken, Is.False, $"{Vector["description"]} - taken, but must be refused ({Vector["basis"]})");

            VectorFiles.AssertReason(Vector, error);

            TestContext.Out.WriteLine($"Refused: {error}");

        }

    }

}
