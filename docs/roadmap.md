# WWCP POI Ecosystem & Conformance Roadmap

The authoritative specification and ecosystem roadmap lives in
[`ROADMAP.md` of WWCP_POI](https://github.com/OpenChargingCloud/WWCP_POI/blob/master/ROADMAP.md)
(vendored in this repository at `libs/WWCP_POI/ROADMAP.md`).

This summary tracks each work package from the perspective of **cross-implementation conformance** between `WWCP_POI3`
(C#) and `WWCP_POI.TS` (TypeScript) in this repository.

| Work Package | Specification (`WWCP_POI`) | C# (`WWCP_POI3`) | TypeScript (`WWCP_POI.TS`) | Golden Vectors (`test-vectors/`) | Status |
|---|---|---|---|---|---|
| **WP 1.1:** Verifier extensions (trust contexts, transitions, meter keys, historical evidence, session prices, publication receipts) | Sections `13` & `14` (`0759aa2`) | `WWCP_POI3/Verifier` | `src/verifier/*` | `poi-verifier.json` (112 base vectors + `SPECIFICATION.md` drift guards) | ✅ Done |
| **WP 1.2:** Charging tariff offer proofs (`offerProof`, completeness, weak groups & provider absence bounds) | Sections `8.4` & `14.7` (`b40a6f0`) | `TryGetOfferProof`, `POI_API`, `VerifiedChargingTariffOffers` (`b40a6f0`) | `verifyChargingTariffOffers`, `POIClient.offers` (`7828156`) | `poi-trust.json` (`offerProofs`, 17 vectors) (`a7312c1`) | ✅ Done |
| **WP 1.3:** Deterministic tariff & offer session cost calculation profile (`"wwcp-poi-tariff-calculation/v1"`) | Section `14.8` & `docs/ChargingTariff.md` (`f5b3dfd`) | `ChargingSessionCost` (`f5b3dfd`) | `calculateChargingSessionCost` (`0c6e8fa`) | `poi-tariffs.json` (30 vectors: 20 accepted + 10 refused) | ✅ Done |
| **WP 1.4:** Privacy-preserving customer consent receipt (`customerConsent/v1`, `customerConsentReceipt/v1`) | Sections `14.5` & `14.9` (`f5b3dfd`) | `CustomerConsent`, `CustomerConsentReceipt`, `CustomerConsentVerification` (`f5b3dfd`) | `src/verifier/customerConsent.ts` (`0c6e8fa`) | `poi-verifier.json` (23 consent vectors: CPO, EMSP offer, pinned, refusals) | ✅ Done |
| **WP 2.1–2.3:** Multi-hub pending co-signing, checkpoint/witness service & attestation gossip | Section `7` open points | `WWCP_POI3` / `RoamingHubCLI` | Client/verifier checks where applicable | Planned (`poi-histories.json` head-selection vectors) | Open |
| **WP 3.1–3.3:** Multi-curve/station meter keys, QI-Digital profile & signed status statements | Sections `8.8`, `12.6`, `14.1` | `WWCP_POI3` | `WWCP_POI.TS` | `poi-qidigital.json` (existing 48) + new meter/status vectors | Open |
| **WP 4.1–4.2:** Signed trust/witness lists, keyStatement & PriceStatement archive retention, PQ evidence records, general absence proofs | Sections `8.8`, `10.7`, `11.6`, `12.6` | `WWCP_POI3` | `WWCP_POI.TS` | Planned (`poi-trust.json`, `poi-histories.json`) | Open |
| **WP 5.1–5.2:** Deterministic three-way merges & remaining templates in `WWCP_POI.TS`, `effectiveLastChanges` spec, EV Taler Phase 3 in `CSMSCLI` | Sections `5.3`, `8.8`, `9.2` | Reference in `WWCP_POI3` | Planned (`src/history`, `src/network/effective.ts`) | Planned (merge & conflict vectors in `poi-histories.json`) | Open |
