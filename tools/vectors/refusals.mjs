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

import { createPublicKey, X509Certificate } from 'node:crypto';
import { AT, CONTEXT, CONTEXTS, CSHARP, EV_TALER_DOC, RUN, SPEC, TYPESCRIPT, anchor, deviation, fail, without } from '../lib/config.mjs';
import { coseKeyOf, ed25519, sha256, sha512, utf8 } from '../lib/crypto.mjs';
import { canonical, hashOf, mth, numberOf, parseRaw } from '../lib/encoding.mjs';
import { at, evTalerOfTheExample, ids, jsonRun, quoted, rawRun, readRun, vectorFile } from '../lib/io.mjs';
import { checkpointIdOf, commitIdOf as identificationOf } from '../lib/poi.mjs';


// =====================================================================================================================
//  6. What an implementation must refuse
// =====================================================================================================================


/**
 * Versions read as WWCP_POI3 reads them, refused in the words both give: `RoamingNetwork.TryParse` and the TryParse of each
 * entity, what the constructor of each refuses of what it read, the references the constructor of the network checks, the
 * values it writes otherwise than given, the offers of an operator overlapping (9.4), the public keys of energy meters as
 * BouncyCastle makes them. WWCP_POI.TS reads a version so since `813e1d7`, `2cbfe60` and `7c4d16e`, which it probed against
 * WWCP_POI3 at `89d2e02`; these vectors are of its cases. QA of the run without its eTags, changed so that only what the
 * vector is about is refused. Where QA has no entity of a kind, with those of a richer QA, as WWCP_POI.TS tests it
 * (`tests/richNetwork.ts`): at DE*GEF a charging pool template, a charging tariff template, a tariff group, a pool group, an
 * offer, a brand and a parking space, DE*GEF*P1 at a grid connection point, an e-mobility provider with a group and an
 * offer, a grid operator with a grid connection point, a meter group and a meter template, a parking operator with a
 * garage, a space, a sensor, a template, a group and a product. A reason leaves out the `(Parameter '...')` .NET appends to
 * the message of an ArgumentException, which names a parameter of a constructor, not what is refused; and the vectors
 * name no decimal with places in a reason, which WWCP_POI3 words in the culture of its machine.
 */
function readAsWWCP_POI3({ qa, named, patched, refuse, notHeld, gefAt, pool1, pool2, tariffAt, templateAt, bsi, DOCS, HELD, ORDER }) {

    const doc        = (name) => `${DOCS}/${name}.md`;
    const RICH_AT    = '2026-12-20T20:11:54.569Z';
    const meta       = { created: RICH_AT, lastChange: RICH_AT };
    if (!(Date.parse(qa.created) <= Date.parse(RICH_AT) && Date.parse(RICH_AT) <= Date.parse(qa.lastChange)))
        fail(`QA.json: ${RICH_AT}, when the richer QA adds its entities, is not within the life of the roaming network`);

    const stationS1  = named(`${pool1}/chargingStations/0`, 'DE*GEF*S1');
    const evseE11    = named(`${stationS1}/EVSEs/0`, 'DE*GEF*E1*1');
    const evseE12    = named(`${stationS1}/EVSEs/1`, 'DE*GEF*E1*2');
    const stAC       = named(`${gefAt}/chargingStationTemplates/0`, 'DE*GEF*ST_AC');
    const emtAC      = named(`${gefAt}/energyMeterTemplates/0`, 'DE*GEF*EMT_AC');
    const emtDC      = named(`${gefAt}/energyMeterTemplates/1`, 'DE*GEF*EMT_DC');
    const groupAC    = named(`${gefAt}/EVSEGroups/0`, 'DE*GEF*EG_AC');
    const gd         = named('/chargingStationManufacturers/0', 'GraphDefined');
    const gdAC44     = named(`${gd}/chargingStationModels/0`, 'GD-AC44');
    const kdm500     = named(`${named('/energyMeterManufacturers/0', 'KERNBERG')}/energyMeterModels/0`, 'KDM-500');
    const tsm        = named('/transparencySoftwareManufacturers/0', 'GraphDefined');
    const release    = named(`${tsm}/transparencySoftware/0`, 'GraphDefined:chargy-1.5.0');
    const component  = `${tariffAt}/elements/0/priceComponents/0`;
    const meterKey   = `${evseE11}/energyMeter/publicKeys/0`;
    const pools      = at(qa, `${gefAt}/chargingPools`).map((_, index) => `${gefAt}/chargingPools/${index}`);
    const status     = at(qa, `${emtDC}/transparencySoftwareStatus/0`);

    if (at(qa, `${stationS1}/EVSEs`).length !== 2 || 'maxPower' in at(qa, stationS1) || at(qa, `${templateAt}/chargingConnectors/0/format`) !== 'SOCKET' ||
        'cableLength' in at(qa, `${templateAt}/chargingConnectors/0`) || 'vat' in at(qa, component) || at(qa, `${component}/type`) !== 'ENERGY' ||
        at(qa, `${gdAC44}/hardwareRevisions`).join() !== '1.0' || at(qa, `${emtAC}/hardwareRevision`) !== '1.4' || at(qa, `${kdm500}/signatureMethods`).join() !== 'OCMF' ||
        at(qa, `${evseE11}/maxPower`) !== 150000 || at(qa, `${emtAC}/role`) !== 'evse' || at(qa, `${tariffAt}/currency`) !== 'EUR')
        fail('QA.json: DE*GEF and the parties of QA are no longer what the vectors of reading change');

    const ofOperator = (error) => `The given JSON representation of a charging station operator is invalid: ${error}`;
    const ofNetwork  = (error) => `The given JSON representation of a roaming network is invalid: ${error}`;
    const holds      = (text)  => `the content holds it as '${text}'`;
    const LEAVES     = 'the content leaves it out';
    const notHeldAt  = (path, reason) => `'${path}' is not written as the content holds it: ${reason}!`;

    // QA with an entity of every kind WWCP_POI3 reads that QA has none of, as the given change leaves them.
    const richer = (change = () => undefined) => {
        const parts = {
            poolTemplates:    [ { '@id': 'DE*GEF*PT_STD', name: { en: 'Standard' }, facilities: [ 'CAFE' ], ...meta } ],
            tariffTemplates:  [ { '@id': 'DE*GEF*TT_BASE', currency: 'EUR', ...meta } ],
            tariffGroups:     [ { '@id': 'DE*GEF*TG_ALL', name: { en: 'All' }, chargingTariffIds: [ 'DE*GEF*T_AC' ], ...meta } ],
            poolGroups:       [ { '@id': 'DE*GEF*PG_ALL', name: { en: 'All' }, chargingPoolIds: [ 'DE*GEF*P1' ], ...meta } ],
            offers:           [ { '@id': 'offer-1', name: { en: 'Ten off' }, discount: { percent: 10, dimensions: [ 'ENERGY' ] }, EVSEGroupIds: [ 'DE*GEF*EG_AC' ], ...meta } ],
            brands:           [ { '@id': 'GEF-Brand', name: { en: 'GEF' } } ],
            parkingSpaces:    [ { '@id': 'gef-space-1', ...meta } ],
            providers:        [ { '@id': 'DE-GDF', name: { en: 'GDF' },
                                  EVSEGroups: [ { '@id': 'DE*GDF*EG_FAV', name: { en: 'Favourites' }, EVSEIds: [ 'DE*GEF*E1*1' ], ...meta } ],
                                  chargingTariffOffers: [ { '@id': 'gdf-offer', name: { en: 'Five off' }, discount: { percent: 5 }, EVSEGroupIds: [ 'DE*GDF*EG_FAV' ], ...meta } ],
                                  ...meta } ],
            gridOperators:    [ { '@id': 'DE*NET', name: { en: 'Net' },
                                  gridConnectionPoints: [ { '@id': 'gcp-1', name: { en: 'Connection 1' }, voltageLevel: 'LowVoltage',
                                                            maintainedBy: { entityType: 'ChargingStationOperator', entityId: 'DE*GEF' },
                                                            energyMeter: { '@id': 'gcp-meter-1', ...meta }, nominalVoltage: 400 } ],
                                  energyMeterGroups: [ { '@id': 'net-meters', name: { en: 'Net meters' }, energyMeterIds: [ 'gcp-meter-1' ], ...meta } ],
                                  energyMeterTemplates: [ { '@id': 'net-meter-template', name: { en: 'Grid meter' }, role: 'grid', ...meta } ],
                                  ...meta } ],
            parkingOperators: [ { '@id': 'DE*PRK', name: { en: 'Parking' },
                                  parkingGarages: [ { '@id': 'garage-1', name: { en: 'Garage' }, chargingStationIds: [ 'DE*GEF*S1' ], parkingProductIds: [ 'P1' ], ...meta } ],
                                  parkingSpaces: [ { '@id': 'space-1', parkingGarageId: 'garage-1', parkingSensorIds: [ 'sensor-1' ], length: 5, width: 2.5, ...meta } ],
                                  parkingSensors: [ { '@id': 'sensor-1', ...meta } ],
                                  parkingSpaceTemplates: [ { '@id': 'space-template-1', ...meta } ],
                                  parkingSpaceGroups: [ { '@id': 'space-group-1', parkingSpaceIds: [ 'space-1' ], ...meta } ],
                                  parkingProducts: [ { '@id': 'P1', minDuration: 0, stopParkingAfterTime: 3600 } ],
                                  ...meta } ],
        };
        change(parts);
        return [ { op: 'add', path: `${gefAt}/chargingPoolTemplates`,   value: parts.poolTemplates },
                 { op: 'add', path: `${gefAt}/chargingTariffTemplates`, value: parts.tariffTemplates },
                 { op: 'add', path: `${gefAt}/chargingTariffGroups`,    value: parts.tariffGroups },
                 { op: 'add', path: `${gefAt}/chargingPoolGroups`,      value: parts.poolGroups },
                 { op: 'add', path: `${gefAt}/chargingTariffOffers`,    value: parts.offers },
                 { op: 'add', path: `${gefAt}/brands`,                  value: parts.brands },
                 { op: 'add', path: `${gefAt}/parkingSpaces`,           value: parts.parkingSpaces },
                 { op: 'add', path: `${pool1}/gridConnectionPointId`,   value: 'gcp-1' },
                 { op: 'add', path: '/eMobilityProviders',              value: parts.providers },
                 { op: 'add', path: '/gridOperators',                   value: parts.gridOperators },
                 { op: 'add', path: '/parkingOperators',                value: parts.parkingOperators } ];
    };

    const version = (id, basis, description, reason, patch, rich) =>
        refuse({ id, kind: 'version', basis, description: rich === undefined ? description : `${description} (QA with an entity of every kind WWCP_POI3 reads)`, ...(typeof reason === 'object' ? { reasons: reason } : { reason }),
                 document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...(rich ?? []), ...patch ]) });

    // ---- Of the roaming network and its operator.
    version('version-read-name-not-an-object',    doc('RoamingNetwork'), 'The name of the roaming network is the number 5, not a text in languages.',
            "JSON property 'name' is not an object!",                                            [ { op: 'replace', path: '/name', value: 5 } ]);
    version('version-read-created-missing',       doc('RoamingNetwork'), 'The roaming network without the timestamp of its creation.',
            `The creation timestamp 'created' of '${qa['@id']}' is missing!`,                    [ { op: 'remove', path: '/created' } ]);
    version('version-read-created-number',        doc('RoamingNetwork'), 'The roaming network created at the number 5.',
            "Invalid creation timestamp '5'!",                                                   [ { op: 'replace', path: '/created', value: 5 } ]);
    version('version-read-data-license-unknown',  doc('RoamingNetwork'), 'The roaming network names the data license XYZ by its identification alone, which is no well-known one.',
            "The data license 'XYZ' is not well-known, so it must be given completely!",         [ { op: 'add', path: '/dataLicenseIds', value: [ 'XYZ' ] } ]);
    version('version-read-network-signing-keys',  doc('RoamingNetwork'), 'The roaming network names signing keys, as null: it has none of its own.',
            "A roaming network has no keys of its own: they are the keys of its operator, 'operator'!", [ { op: 'add', path: '/signingKeys', value: null } ]);
    version('version-read-operator-homepage',     doc('RoamingNetworkOperator'), 'The operator of the roaming network names the homepage https://x_y.org, of a host name with an underscore.',
            "Invalid homepage 'https://x_y.org'!",                                               [ { op: 'add', path: '/operator/homepage', value: 'https://x_y.org' } ]);

    // ---- Of the charging station operator, its pools, stations, EVSEs, connectors and energy meters.
    version('version-read-pools-not-an-array',    doc('ChargingStationOperator'), 'DE*GEF names its charging pools as the text x.',
            'The charging pools must be a JSON array!',                                         [ { op: 'replace', path: `${gefAt}/chargingPools`, value: 'x' } ]);
    version('version-read-logo-without-url',      doc('ChargingStationOperator'), 'DE*GEF names a logo without its URL.',
            'A logo requires an URI!',                                                           [ { op: 'add', path: `${gefAt}/logos`, value: [ {} ] } ]);
    version('version-read-latitude',              doc('ChargingPool'), 'DE*GEF*P1 lies at the latitude 91.',
            "Invalid geo location: Invalid 'latitude' value!",                                   [ { op: 'replace', path: `${pool1}/geoLocation/lat`, value: 91 } ]);
    version('version-read-address-without-street', doc('ChargingPool'), 'DE*GEF*P1 names an address without its street.',
            "Invalid address: Missing property 'street'!",                                       [ { op: 'add', path: `${pool1}/address`, value: { postalCode: '07745', city: { en: 'Jena' }, country: 'DE' } } ]);
    version('version-read-opening-times-reversed', doc('ChargingPool'), 'DE*GEF*P1 is open on Mondays from 20:00 to 08:00, a period ending before it begins.',
            "Invalid opening times: The end period '08:00h' must be after the start period '20:00h'!",
            [ { op: 'add', path: `${pool1}/openingTimes`, value: { regularOpenings: [ { monday: [ { begin: '20:00', end: '08:00' } ] } ] } } ]);
    version('version-read-image-without-type',    doc('ChargingPool'), 'DE*GEF*P1 names an image without its type.',
            `Invalid images '{"url":"https://example.org/p.png","category":"photo"}': Missing JSON property 'type'!`,
            [ { op: 'add', path: `${pool1}/images`, value: [ { url: 'https://example.org/p.png', category: 'photo' } ] } ]);
    version('version-read-authentication-mode-untrimmed', doc('ChargingPool'), "DE*GEF*P1 names the authentication mode ' RFID', with a space before it.",
            `Invalid authentication mode '{"type":" RFID"}': Invalid authentication mode: The type of an authentication mode must be a text without surrounding whitespace!`,
            [ { op: 'add', path: `${pool1}/authenticationModes`, value: [ { type: ' RFID' } ] } ]);
    version('version-read-energy-mix-percentage', doc('ChargingPool'), 'DE*GEF*P1 names an energy mix of 160 % wind.',
            'Invalid energy mix: energySources[0][1]: expected a percentage between 0 and 100!',
            [ { op: 'add', path: `${pool1}/energyMix`, value: { energySources: [ [ 'Wind', '160 %' ] ], environmentalImpacts: [], supplierName: { en: 'S' }, productName: { en: 'P' } } } ]);
    version('version-read-station-above-its-evses', doc('ChargingStation'), 'DE*GEF*S1 has a maximum power of 999999 W, its two EVSEs one of 1 W each.',
            "The given JSON representation of a charging station is invalid: The maximum power of the charging station 'DE*GEF*S1', 999999 W, must not exceed the 2 W of all its EVSEs together!",
            [ { op: 'add', path: `${stationS1}/maxPower`, value: 999999 }, { op: 'replace', path: `${evseE11}/maxPower`, value: 1 }, { op: 'replace', path: `${evseE12}/maxPower`, value: 1 } ]);
    version('version-read-current-type',          doc('EVSE'), 'DE*GEF*E1*1 names the current type dc, in lower case.',
            "Invalid current type 'dc'!",                                                        [ { op: 'replace', path: `${evseE11}/currentTypes`, value: [ 'dc' ] } ]);
    version('version-read-energy-meter-not-an-object', doc('EVSE'), 'DE*GEF*E1*1 names its energy meter as the text x.',
            'The energy meter must be a JSON object!',                                          [ { op: 'replace', path: `${evseE11}/energyMeter`, value: 'x' } ]);
    version('version-read-connector-format',      doc('EVSETemplate'), 'The charging connector of DE*GEF*ET_AC is of the format socket, in lower case.',
            "Invalid charging connector format 'socket'!",                                       [ { op: 'replace', path: `${templateAt}/chargingConnectors/0/format`, value: 'socket' } ]);
    version('version-read-socket-with-cable',     doc('EVSETemplate'), 'The charging connector of DE*GEF*ET_AC, a socket, names a cable length of 2 m.',
            "The charging connector '1' is a socket: it has no cable of its own!",               [ { op: 'add', path: `${templateAt}/chargingConnectors/0/cableLength`, value: 2 } ]);
    version('version-read-meter-role',            doc('EnergyMeterTemplate'), 'DE*GEF*EMT_AC names its role as the number 5.',
            "Invalid energy meter role '5'!",                                                    [ { op: 'replace', path: `${emtAC}/role`, value: 5 } ]);
    version('version-read-legal-status',          doc('EnergyMeterTemplate'), `DE*GEF*EMT_DC names the legal status of its transparency software ${status.transparencySoftwareId} as the number 5.`,
            `Invalid transparency software status '${JSON.stringify({ ...status, legalStatus: 5 })}': Invalid legal status '5'!`,
            [ { op: 'replace', path: `${emtDC}/transparencySoftwareStatus/0/legalStatus`, value: 5 } ]);

    // ---- Of identifications, as their types read them.
    version('version-read-tariff-id-lowercase',   `${SPEC}, 2`, 'The charging tariff DE*GEF*T_AC identified in lower case, de*gef*t_ac.',
            "Invalid 'charging tariff identification'!",                                         [ { op: 'replace', path: `${tariffAt}/@id`, value: 'de*gef*t_ac' } ]);
    version('version-read-pool-without-id',       doc('ChargingPool'), 'DE*GEF*P1 without its identification.',
            "Missing JSON property '@id'!",                                                      [ { op: 'remove', path: `${pool1}/@id` } ]);
    version('version-read-group-member-id',       doc('EVSEGroup'), 'The EVSE group DE*GEF*EG_AC names its member DE*GEF*E2*1 in lower case, de*gef*e2*1.',
            "Invalid member identification 'de*gef*e2*1'!",                                      [ { op: 'replace', path: `${groupAC}/EVSEIds`, value: [ 'de*gef*e2*1' ] } ]);
    version('version-read-template-id',           doc('ChargingStation'), 'DE*GEF*S1 names its template DE*GEF*ST_DC in lower case, de*gef*st_dc.',
            "Invalid template identification 'de*gef*st_dc'!",                                   [ { op: 'replace', path: `${stationS1}/templateIds`, value: [ 'de*gef*st_dc' ] } ]);
    version('version-read-provider-id',           doc('EMobilityProvider'), 'The e-mobility provider identified as DE-GDFX, a provider identification of four characters.',
            "Invalid 'e-mobility provider identification'!",                                     [], richer(parts => { parts.providers[0]['@id'] = 'DE-GDFX'; }));

    // ---- Of charging tariffs, their elements, templates and offers.
    version('version-read-tariff-currency',       doc('ChargingTariff'), 'DE*GEF*T_AC in the currency eur, in lower case.',
            "The currency of the charging tariff 'DE*GEF*T_AC' must be an ISO 4217 code, not 'eur'!", [ { op: 'replace', path: `${tariffAt}/currency`, value: 'eur' } ]);
    version('version-read-price-component-without-type', doc('ChargingTariff'), 'The price component of DE*GEF*T_AC without its type.',
            'A price component needs its type!',                                                 [ { op: 'remove', path: `${component}/type` } ]);
    version('version-read-price-component-without-price', doc('ChargingTariff'), 'The price component of DE*GEF*T_AC without its price.',
            "Missing JSON property 'price'!",                                                    [ { op: 'remove', path: `${component}/price` } ]);
    version('version-read-price-component-step-size-text', doc('ChargingTariff'), 'The price component of DE*GEF*T_AC of the step size x, a text.',
            "Invalid value for 'step size'!",                                                    [ { op: 'replace', path: `${component}/stepSize`, value: 'x' } ]);
    version('version-read-price-component-vat',   doc('ChargingTariff'), 'The price component of DE*GEF*T_AC with a VAT of 120 percent.',
            'The VAT of an ENERGY price component must be between 0 and 100 percent!',          [ { op: 'add', path: `${component}/vat`, value: 120 } ]);
    version('version-read-price-component-without-step-size', doc('ChargingTariff'), 'The price component of DE*GEF*T_AC, of energy, without its step size.',
            'An ENERGY price component needs a positive step size!',                            [ { op: 'remove', path: `${component}/stepSize` } ]);
    version('version-read-restriction-start-time', doc('ChargingTariff'), 'The element of DE*GEF*T_AC restricted to the start time 9:00, of one digit of its hour.',
            "Invalid startTime '9:00', expected HH:mm!",                                         [ { op: 'add', path: `${tariffAt}/elements/0/restrictions`, value: { startTime: '9:00' } } ]);
    version('version-read-restriction-power-reversed', doc('ChargingTariff'), 'The element of DE*GEF*T_AC restricted to a minimum power of 50 and a maximum power of 10.',
            'Invalid charging tariff restrictions: The minimum power of a charging tariff restriction must not exceed its maximum!',
            [ { op: 'add', path: `${tariffAt}/elements/0/restrictions`, value: { minPower: 50, maxPower: 10 } } ]);
    version('version-read-offer-neither-price-nor-discount', doc('ChargingTariffOffer'), 'The offer offer-1 of DE*GEF without its discount, and without a price of its own.',
            "The given JSON representation of a charging tariff offer is invalid: The charging tariff offer 'offer-1' must have exactly one of a price of its own and a discount!",
            [], richer(parts => { delete parts.offers[0].discount; }));
    version('version-read-offer-price-without-currency', doc('ChargingTariffOffer'), 'The offer offer-1 of DE*GEF with a price of its own, a charging tariff without its currency, instead of its discount.',
            "The currency of the price of the charging tariff offer 'offer-1' must be an ISO 4217 code!",
            [], richer(parts => { delete parts.offers[0].discount; parts.offers[0].chargingTariff = { elements: [ { priceComponents: [ { type: 'FLAT', price: 1 } ] } ] }; }));
    version('version-read-discount-dimensions-empty', doc('ChargingTariffOffer'), 'The offer offer-1 of DE*GEF with a discount of 10 percent of no dimensions, an empty array.',
            'The dimensions of a discount must not be empty: without them, it reduces all of them!',
            [], richer(parts => { parts.offers[0].discount = { percent: 10, dimensions: [] }; }));

    // ---- Of the parties: manufacturers and their models, releases, e-mobility providers, grid and parking operators.
    version('version-read-manufacturer-homepage', doc('ChargingStationManufacturer'), 'GraphDefined, the manufacturer of charging stations, names its homepage as the number 5.',
            "Invalid homepage '5'!",                                                             [ { op: 'replace', path: `${gd}/homepage`, value: 5 } ]);
    version('version-read-model-evses-none',      doc('ChargingStationManufacturer'), 'The charging station model GD-AC44 of no EVSEs.',
            "The given JSON representation of a charging station model is invalid: The number of EVSEs of the charging station model 'GD-AC44' must be at least one!",
            [ { op: 'replace', path: `${gdAC44}/numberOfEVSEs`, value: 0 } ]);
    version('version-read-meter-model-accuracy-class', doc('EnergyMeterManufacturer'), "The energy meter model KDM-500 of the accuracy class ' 0.5S', with a space before it.",
            "The given JSON representation of an energy meter model is invalid: The accuracy class of the energy meter model 'KDM-500' must not be empty nor begin or end with whitespace!",
            [ { op: 'replace', path: `${kdm500}/accuracyClass`, value: ' 0.5S' } ]);
    version('version-read-cra-role',              doc('TransparencySoftwareManufacturer'), 'The manufacturer of the transparency software names its role under the Cyber Resilience Act as MANUFACTURER, in upper case.',
            "The role 'MANUFACTURER' under the Cyber Resilience Act must be one of manufacturer, openSourceSoftwareSteward!",
            [ { op: 'replace', path: `${tsm}/craRole`, value: 'MANUFACTURER' } ]);
    version('version-read-release-without-name',  doc('TransparencySoftwareManufacturer'), 'The release GraphDefined:chargy-1.5.0 without its name.',
            'TransparencySoftware: name: expected a multi-language object.',                     [ { op: 'remove', path: `${release}/name` } ]);
    version('version-read-release-repository-relative', doc('TransparencySoftwareManufacturer'), 'The release GraphDefined:chargy-1.5.0 names its source code repository as github.com/x, without its scheme.',
            'TransparencySoftware: sourceCodeRepository: expected an absolute URL.',             [ { op: 'replace', path: `${release}/sourceCodeRepository`, value: 'github.com/x' } ]);
    version('version-read-provider-group-of-another', doc('EMobilityProvider'), 'DE-GDF has the EVSE group DE*XYZ*EG_FAV, of another provider.',
            "The given JSON representation of an e-mobility provider is invalid: The group 'DE*XYZ*EG_FAV' does not belong to the e-mobility provider 'DE-GDF'!",
            [], richer(parts => { parts.providers[0].EVSEGroups[0]['@id'] = 'DE*XYZ*EG_FAV'; parts.providers[0].chargingTariffOffers[0].EVSEGroupIds = [ 'DE*XYZ*EG_FAV' ]; }));
    version('version-read-grid-connection-point-maintainer', doc('GridOperator'), 'The grid connection point gcp-1 of DE*NET maintained by DE*NET, a grid operator.',
            "The given JSON representation of a grid connection point is invalid: Besides its grid operator, the grid connection point 'gcp-1' can only be maintained by a charging station operator or a parking operator, not by the GridOperator 'DE*NET'!",
            [], richer(parts => { parts.gridOperators[0].gridConnectionPoints[0].maintainedBy = { entityType: 'GridOperator', entityId: 'DE*NET' }; }));
    version('version-read-meter-group-member-unknown', doc('GridOperator'), 'The energy meter group net-meters of DE*NET names the meter nope, which DE*NET does not have.',
            "The given JSON representation of a grid operator is invalid: The member 'nope' of the group 'net-meters' is unknown at the grid operator 'DE*NET'!",
            [], richer(parts => { parts.gridOperators[0].energyMeterGroups[0].energyMeterIds = [ 'nope' ]; }));
    version('version-read-garage-product-unknown', doc('ParkingOperator'), 'The parking garage garage-1 of DE*PRK names the parking product p1, which DE*PRK has as P1 only.',
            "The given JSON representation of a parking operator is invalid: The parking product 'p1' of the parking garage 'garage-1' is unknown at the parking operator 'DE*PRK'!",
            [], richer(parts => { parts.parkingOperators[0].parkingGarages[0].parkingProductIds = [ 'p1' ]; }));
    version('version-read-parking-space-length',  doc('ParkingSpace'), 'The parking space space-1 of DE*PRK of the length 0.',
            "The given JSON representation of a parking space is invalid: The length of the parking space 'space-1' must be positive!",
            [], richer(parts => { parts.parkingOperators[0].parkingSpaces[0].length = 0; }));
    version('version-read-brand-without-name',    doc('Brand'), 'The brand GEF-Brand of DE*GEF without its name.',
            "The brand 'GEF-Brand' needs its name!",                                            [], richer(parts => { delete parts.brands[0].name; }));

    // ---- Of the constructor of a charging station operator: its templates, tariffs, groups and offers.
    version('version-read-operator-tariff-unknown', doc('ChargingStationOperator'), 'DE*GEF without its charging tariffs, which its EVSE templates name.',
            ofOperator("The charging tariff 'DE*GEF*T_AC' of the template 'DE*GEF*ET_AC' is unknown at the operator 'DE*GEF'!"), [ { op: 'remove', path: `${gefAt}/chargingTariffs` } ]);
    version('version-read-operator-template-unknown', doc('ChargingStationOperator'), 'DE*GEF without its EVSE templates, which its EVSEs name.',
            ofOperator("The template 'DE*GEF*ET_DC' of the EVSE 'DE*GEF*E1*1' is unknown at the operator 'DE*GEF'!"), [ { op: 'remove', path: `${gefAt}/EVSETemplates` } ]);
    version('version-read-operator-group-member-unknown', doc('ChargingStationOperator'), 'DE*GEF without its charging pools, whose EVSEs its groups name.',
            ofOperator("The member 'DE*GEF*E2*1' of the group 'DE*GEF*EG_AC' is unknown at the operator 'DE*GEF'!"), [ { op: 'remove', path: `${gefAt}/chargingPools` } ]);
    version('version-read-tariff-without-currency', doc('ChargingTariff'), 'DE*GEF*T_AC without its currency, which no template gives it.',
            ofOperator("The charging tariff 'DE*GEF*T_AC' has no currency, neither of its own nor of its templates!"), [ { op: 'remove', path: `${tariffAt}/currency` } ]);
    version('version-read-tariff-min-above-template-max', doc('ChargingTariffTemplate'), 'DE*GEF*T_AC of the minimum price 5, of its template DE*GEF*TT_BASE of the maximum price 2.',
            ofOperator("The charging tariff 'DE*GEF*T_AC' with the properties of its templates 'DE*GEF*TT_BASE' is invalid: The minimum price of the charging tariff 'DE*GEF*T_AC' must not exceed its maximum price!"),
            [ { op: 'add', path: `${tariffAt}/templateIds`, value: [ 'DE*GEF*TT_BASE' ] }, { op: 'add', path: `${tariffAt}/minPrice`, value: { excludingVAT: 5 } } ],
            richer(parts => { parts.tariffTemplates[0].maxPrice = { excludingVAT: 2 }; }));
    version('version-read-offer-group-unknown',   doc('ChargingTariffOffer'), 'The offer offer-1 of DE*GEF for the EVSE group DE*GEF*EG_NONE, which DE*GEF does not have.',
            ofOperator("The EVSE group 'DE*GEF*EG_NONE' of the charging tariff offer 'offer-1' is unknown at the operator 'DE*GEF'!"),
            [], richer(parts => { parts.offers[0].EVSEGroupIds = [ 'DE*GEF*EG_NONE' ]; }));
    version('version-read-pool-group-of-another', doc('ChargingPoolGroup'), 'DE*GEF has the charging pool group DE*XYZ*PG_ALL, of another operator.',
            ofOperator("The group 'DE*XYZ*PG_ALL' does not belong to the operator 'DE*GEF'!"),  [], richer(parts => { parts.poolGroups[0]['@id'] = 'DE*XYZ*PG_ALL'; }));
    version('version-read-operator-parking-space-in-garage', doc('ParkingSpace'), 'The parking space gef-space-1 of DE*GEF in the parking garage garage-1: only a parking space of a parking operator is in one.',
            ofOperator("The parking space 'gef-space-1' of the operator 'DE*GEF' can be in no parking garage, and have no parking sensors or parking products: only those of a parking operator can!"),
            [], richer(parts => { parts.parkingSpaces[0].parkingGarageId = 'garage-1'; }));
    version('version-read-tariff-twice',          doc('ChargingTariff'), 'DE*GEF has DE*GEF*T_AC also as DE*GEF*T_A*C, the same identification but for a *.',
            ofOperator("The charging tariff 'DE*GEF*T_A*C' of the operator 'DE*GEF' must not be given twice!"),
            [ { op: 'add', path: `${gefAt}/chargingTariffs/-`, value: { ...at(qa, tariffAt), '@id': 'DE*GEF*T_A*C' } } ]);

    // ---- References the constructor of the roaming network checks.
    const REFS = doc('RoamingNetwork');
    version('version-ref-manufacturer-unknown',   REFS, 'The roaming network without its manufacturers of charging stations, which the station templates of DE*GEF name.',
            ofNetwork("The manufacturer 'GraphDefined' of the charging station template 'DE*GEF*ST_AC' is unknown in the roaming network!"), [ { op: 'remove', path: '/chargingStationManufacturers' } ]);
    version('version-ref-hardware-revision-without-model', REFS, 'The charging station template DE*GEF*ST_AC without its model, its hardware revision named.',
            ofNetwork("The hardware revision '1.0' of the charging station 'DE*GEF*S2' is named without its model!"), [ { op: 'remove', path: `${stAC}/modelId` } ]);
    version('version-ref-hardware-revision-of-no-model', REFS, 'The charging station model GD-AC44 without its hardware revisions, of which DE*GEF*ST_AC names 1.0.',
            ofNetwork("The hardware revision '1.0' of the charging station template 'DE*GEF*ST_AC' is no hardware revision of its model 'GD-AC44' of 'GraphDefined'!"), [ { op: 'remove', path: `${gdAC44}/hardwareRevisions` } ]);
    version('version-ref-evse-above-its-model',   REFS, 'DE*GEF*E1*1 of a maximum power of 999999 kW, its model GD-DC300 of 300 kW.',
            ofNetwork("The maximum power of the EVSE 'DE*GEF*E1*1', 999999 kW, is above the one of the model 'GD-DC300' of 'GraphDefined' of its charging station 'DE*GEF*S1', 300 kW!"),
            [ { op: 'replace', path: `${evseE11}/maxPower`, value: 999999000 } ]);
    version('version-ref-meter-template-model-without-manufacturer', REFS, 'The energy meter template DE*GEF*EMT_AC names its model SM-3 without its manufacturer.',
            ofNetwork("The energy meter template 'DE*GEF*EMT_AC' names the model 'SM-3' without its manufacturer!"), [ { op: 'remove', path: `${emtAC}/manufacturerId` } ]);
    version('version-ref-meter-hardware-revision-without-model', REFS, 'The energy meter template DE*GEF*EMT_AC without its model, its hardware revision named.',
            ofNetwork("The energy meter 'DE*GEF*M2*1' names the hardware revision '1.4' without its model!"), [ { op: 'remove', path: `${emtAC}/modelId` } ]);
    version('version-ref-meter-manufacturer-unknown', REFS, 'The roaming network without its manufacturers of energy meters, which a certificate names.',
            ofNetwork("The manufacturer 'KERNBERG' of the certificate 'PTB:2026-0017' is unknown in the roaming network!"), [ { op: 'remove', path: '/energyMeterManufacturers' } ]);
    version('version-ref-release-unknown',        REFS, 'The roaming network without its manufacturers of transparency software, whose release a certificate names.',
            ofNetwork("The transparency software release 'GraphDefined:chargy-1.5.0' of the certificate 'PTB:2026-0017' is unknown in the roaming network!"), [ { op: 'remove', path: '/transparencySoftwareManufacturers' } ]);
    version('version-ref-certificate-unknown',    REFS, 'The roaming network without its conformity assessment bodies, whose certificate DE*GEF*ST_DC names.',
            ofNetwork("The certificate 'PTB:2026-0042' of the charging station template 'DE*GEF*ST_DC' is unknown in the roaming network!"), [ { op: 'remove', path: '/conformityAssessmentBodies' } ]);
    version('version-ref-meter-not-of-the-certificate', REFS, 'The energy meter of DE*GEF*E1*1 without its template, so of no model the certificate of its station was issued with.',
            ofNetwork("The energy meter 'DE*GEF*M1*1' of the charging station 'DE*GEF*S1' is none of the energy meters the certificate 'PTB:2026-0042' was issued with!"), [ { op: 'remove', path: `${evseE11}/energyMeter/templateIds` } ]);
    version('version-ref-meter-with-station-certificate', REFS, 'The energy meter template DE*GEF*EMT_AC names the certificate PTB:2026-0042, of a charging station model.',
            ofNetwork("The certificate 'PTB:2026-0042' of the energy meter 'DE*GEF*M2*1' is for the charging station model 'GD-DC300' of 'GraphDefined', not for a model of energy meters!"),
            [ { op: 'add', path: `${emtAC}/certificateIds`, value: [ 'PTB:2026-0042' ] } ]);
    version('version-ref-meter-signature-method', REFS, 'The energy meter template DE*GEF*EMT_AC names the signature method EDL40, which its model SM-3 does not have.',
            ofNetwork("The energy meter 'DE*GEF*M2*1' signs with 'EDL40', no signature method of its model 'SM-3' of 'SAALE'!"), [ { op: 'replace', path: `${emtAC}/signatureMethods`, value: [ 'EDL40' ] } ]);
    version('version-ref-grid-connection-point-unknown', REFS, 'DE*GEF*P1 at the grid connection point gcp-9, which no grid operator has.',
            ofNetwork("The grid connection point 'gcp-9' of the charging pool 'DE*GEF*P1' is unknown in the roaming network!"),
            [ { op: 'add', path: `${pool1}/gridConnectionPointId`, value: 'gcp-9' } ], richer());
    version('version-ref-parking-space-unknown',  REFS, 'DE*GEF*S1 at the parking space space-9, which no party has.',
            ofNetwork("The parking space 'space-9' of the charging station 'DE*GEF*S1' is unknown in the roaming network!"),
            [ { op: 'add', path: `${stationS1}/parkingSpaceIds`, value: [ 'space-9' ] } ], richer());
    version('version-ref-garage-station-unknown', REFS, 'The parking garage garage-1 of DE*PRK names the charging station DE*GEF*S9, which DE*GEF does not have.',
            ofNetwork("The charging station 'DE*GEF*S9' of the parking garage 'garage-1' is unknown in the roaming network!"),
            [], richer(parts => { parts.parkingOperators[0].parkingGarages[0].chargingStationIds = [ 'DE*GEF*S9' ]; }));
    version('version-ref-maintainer-unknown',     REFS, 'The grid connection point gcp-1 maintained by the charging station operator DE*XYZ, which the roaming network does not have.',
            ofNetwork("The maintainer of the grid connection point 'gcp-1', the ChargingStationOperator 'DE*XYZ', is unknown in the roaming network!"),
            [], richer(parts => { parts.gridOperators[0].gridConnectionPoints[0].maintainedBy = { entityType: 'ChargingStationOperator', entityId: 'DE*XYZ' }; }));
    version('version-ref-provider-twice',         REFS, 'The e-mobility provider DE-GDF given twice, the second time as DE*GDF.',
            ofNetwork("The e-mobility provider 'DE*GDF' must not be given twice!"),
            [], richer(parts => { parts.providers.push({ '@id': 'DE*GDF', name: { en: 'GDF2' }, created: qa.created, lastChange: qa.created }); }));
    const identityKey = at(qa, `${gd}/identityKeys/0`);
    version('version-ref-key-of-two-parties',     REFS, 'DE-GDF names the identity key of GraphDefined, the manufacturer of charging stations, as its own.',
            ofNetwork(`The key '${identityKey['@id']}' of the ChargingStationManufacturer 'GraphDefined' is a key of the EMobilityProvider 'DE-GDF' as well: a key belongs to one party only!`),
            [], richer(parts => { parts.providers[0].identityKeys = [ identityKey ]; }));

    // ---- Values WWCP_POI3 writes otherwise than given (2, Written forms), in the words of `notHeld`.
    version('version-held-last-change-missing',   HELD, 'DE*GEF*P2 without its lastChange, which WWCP_POI3 writes of its own: the timestamp of its creation.',
            notHeld(`${pool2}/lastChange`, holds(JSON.stringify(at(qa, `${pool2}/created`)))), [ { op: 'remove', path: `${pool2}/lastChange` } ]);
    version('version-held-party-name-missing',    HELD, 'GraphDefined, the manufacturer of charging stations, without its name, which WWCP_POI3 makes up of its own.',
            notHeld(`${gd}/name`, holds(`{"en":"Charging Station Manufacturer 'GraphDefined'"}`)), [ { op: 'remove', path: `${gd}/name` } ]);
    version('version-held-name-empty',            HELD, 'DE*GEF*P1 names its name as a text in no language, which WWCP_POI3 leaves out.',
            notHeld(`${pool1}/name`, LEAVES),                                                    [ { op: 'replace', path: `${pool1}/name`, value: {} } ]);
    version('version-held-license-urls-missing',  HELD, 'The open source license of GraphDefined:chargy-1.5.0 without its URLs, which WWCP_POI3 writes also empty.',
            notHeld(`${release}/openSourceLicenses/0/URLs`, holds('[]')),                       [ { op: 'remove', path: `${release}/openSourceLicenses/0/URLs` } ]);
    version('version-held-id-number',             HELD, 'BSI identified by the number 5, which WWCP_POI3 writes as a text.',
            notHeld(`${bsi}/@id`, holds('"5"')),                                                 [ { op: 'replace', path: `${bsi}/@id`, value: 5 } ]);
    version('version-held-connector-type-number', HELD, 'The charging connector of DE*GEF*ET_AC of the type 5, which WWCP_POI3 writes as a text.',
            notHeld(`${templateAt}/chargingConnectors/0/type`, holds('"5"')),                   [ { op: 'replace', path: `${templateAt}/chargingConnectors/0/type`, value: 5 } ]);
    version('version-held-property-unknown',      HELD, 'DE*GEF*P2 names the property colour, which WWCP_POI3 does not write.',
            notHeld(`${pool2}/colour`, LEAVES),                                                  [ { op: 'add', path: `${pool2}/colour`, value: 'green' } ]);
    version('version-held-restriction-unknown',   HELD, 'The element of DE*GEF*T_AC from 08:00 and to a state of charge of at most 80 %, maxStateOfCharge, a restriction no charging tariff has: a reader not knowing it would price every session from 08:00 so (D18).',
            notHeld(`${tariffAt}/elements/0/restrictions/maxStateOfCharge`, LEAVES),            [ { op: 'add', path: `${tariffAt}/elements/0/restrictions`, value: { startTime: '08:00', maxStateOfCharge: 80 } } ]);
    version('version-held-key-statement-property', HELD, 'The key statement of the operator of the roaming network names the property x, which WWCP_POI3 does not write.',
            { [CSHARP]: "A key statement must not name the property 'x'!", [TYPESCRIPT]: notHeld('/operator/keyStatement/x', LEAVES) },                                         [ { op: 'add', path: '/operator/keyStatement/x', value: 1 } ]);
    version('version-held-data-license-of-a-view', HELD, 'DE*GEF*P2 names the data license ODbL by its identification alone, as a view does: a version names it completely.',
            notHeld(`${pool2}/dataLicenseIds`, LEAVES),                                          [ { op: 'add', path: `${pool2}/dataLicenseIds`, value: [ 'ODbL' ] } ]);
    version('version-held-release-property',      HELD, 'The release GraphDefined:chargy-1.5.0 names the property x, which a release does not have.',
            "TransparencySoftware: Unknown property 'x'.",                                       [ { op: 'add', path: `${release}/x`, value: 1 } ]);
    version('version-held-operator-id-lowercase', HELD, 'DE*GEF identified in lower case, de*gef, which WWCP_POI3 writes in upper case.',
            notHeld(`${gefAt}/@id`, holds('"DE*GEF"')),                                          [ { op: 'replace', path: `${gefAt}/@id`, value: 'de*gef' } ]);
    version('version-held-homepage-without-scheme', HELD, 'GraphDefined names its homepage without its scheme, which WWCP_POI3 writes with https://.',
            notHeld(`${gd}/homepage`, holds(JSON.stringify(at(qa, `${gd}/homepage`)))),        [ { op: 'replace', path: `${gd}/homepage`, value: at(qa, `${gd}/homepage`).replace('https://', '') } ]);
    version('version-held-meter-role-upper-case', HELD, 'DE*GEF*EMT_AC names its role as EVSE, in upper case, which WWCP_POI3 writes as evse.',
            notHeld(`${emtAC}/role`, holds('"evse"')),                                          [ { op: 'replace', path: `${emtAC}/role`, value: 'EVSE' } ]);
    version('version-held-signature-method-lower-case', HELD, 'The energy meter model KDM-500 names its signature method as ocmf, in lower case, which WWCP_POI3 writes as OCMF.',
            notHeld(`${kdm500}/signatureMethods/0`, holds('"OCMF"')),                           [ { op: 'replace', path: `${kdm500}/signatureMethods`, value: [ 'ocmf' ] } ]);
    version('version-held-currency-untrimmed',    HELD, "DE*GEF*T_AC in the currency 'EUR ', with a space after it, which WWCP_POI3 writes trimmed.",
            notHeld(`${tariffAt}/currency`, holds('"EUR"')),                                    [ { op: 'replace', path: `${tariffAt}/currency`, value: 'EUR ' } ]);
    version('version-held-provider-without-name', HELD, 'The e-mobility provider DE-GDF without its name, which WWCP_POI3 makes up of its own.',
            notHeld('/eMobilityProviders/0/name', holds(`{"en":"E-Mobility Provider 'DE-GDF'"}`)),
            [ { op: 'add', path: '/eMobilityProviders', value: [ { '@id': 'DE-GDF', created: qa.created, lastChange: qa.created } ] } ]);

    // A number, a boolean or a text given as another JSON type WWCP_POI3 reads, which it writes as its own.
    version('version-held-max-power-text',        HELD, "DE*GEF*E1*1 names its maximum power as the text ' 150000 ', which WWCP_POI3 reads and writes as the number 150000.",
            notHeld(`${evseE11}/maxPower`, holds('150000')),                                    [ { op: 'replace', path: `${evseE11}/maxPower`, value: ' 150000 ' } ]);
    version('version-held-nominal-voltage-text',  HELD, 'The grid connection point gcp-1 names its nominal voltage as the text 400, which WWCP_POI3 writes as a number.',
            notHeld('/gridOperators/0/gridConnectionPoints/0/nominalVoltage', holds('400')),
            [], richer(parts => { parts.gridOperators[0].gridConnectionPoints[0].nominalVoltage = '400'; }));
    version('version-held-boolean-text',          HELD, 'DE*GEF*P1 names whether it can be charged at when closed as the text TRUE, which WWCP_POI3 writes as true.',
            notHeld(`${pool1}/chargingWhenClosed`, holds('true')),                              [ { op: 'add', path: `${pool1}/chargingWhenClosed`, value: 'TRUE' } ]);
    version('version-held-boolean-number',        HELD, 'The charging connector of DE*GEF*ET_AC names whether it is lockable as the number 0, which WWCP_POI3 writes as false.',
            notHeld(`${templateAt}/chargingConnectors/0/lockable`, holds('false')),             [ { op: 'add', path: `${templateAt}/chargingConnectors/0/lockable`, value: 0 } ]);
    version('version-held-text-number',           HELD, 'The roaming network names its data source as the number 5, which WWCP_POI3 writes as a text.',
            notHeld('/dataSource', holds('"5"')),                                                [ { op: 'add', path: '/dataSource', value: 5 } ]);
    version('version-held-image-height-text',     HELD, 'DE*GEF*P1 names an image of the height +5, a text, which WWCP_POI3 writes as the number 5.',
            notHeld(`${pool1}/images/0/height`, holds('5')),
            [ { op: 'add', path: `${pool1}/images`, value: [ { url: 'https://example.com/a.png', category: 'photo', type: 'image/png', height: '+5' } ] } ]);
    version('version-held-duration-text',         HELD, 'DE*GEF*E1*1 names its maximum reservation duration as the text 600.0, which WWCP_POI3 writes as the number 600.',
            notHeld(`${evseE11}/maxReservationDuration`, holds('600')),                         [ { op: 'add', path: `${evseE11}/maxReservationDuration`, value: '600.0' } ]);

    // Opening times as Styx writes them: 24/7 always, hours of two digits, periods UTC.
    const openingAt = `${dottedOf(pool1)}.openingTimes`;
    const opening   = (id, description, reason, openingTimes) =>
        version(id, HELD, `DE*GEF*P1 is open ${description}.`, reason, [ { op: 'add', path: `${pool1}/openingTimes`, value: openingTimes } ]);
    const monday    = (begin) => [ { monday: [ { begin, end: '20:00' } ] } ];
    opening('version-held-opening-times-without-24-7', 'on Mondays from 08:00 to 20:00, not saying whether it is open 24/7, which Styx writes always',
            notHeldAt(`${openingAt}.24/7`, holds('false')),                                     { regularOpenings: monday('08:00') });
    opening('version-held-opening-times-empty',   'by regular openings given as an empty array, 24/7, which Styx leaves out',
            notHeldAt(`${openingAt}.regularOpenings`, 'a list without elements is left out'),  { '24/7': true, regularOpenings: [] });
    opening('version-held-opening-hour-one-digit', 'on Mondays from 8:00, of one digit of its hour, which Styx writes as 08:00',
            notHeldAt(`${openingAt}.regularOpenings[0].monday[0].begin`, holds('"08:00"')),    { '24/7': false, regularOpenings: monday('8:00') });
    opening('version-held-closing-offset',        '24/7 but for an exceptional closing beginning at a time with the offset +01:00, which Styx writes UTC',
            notHeldAt(`${openingAt}.exceptionalClosings[0]`, holds('"2026-12-23T23:00:00.000Z -> 2026-12-25T00:00:00.000Z"')),
            { '24/7': true, exceptionalClosings: [ '2026-12-24T00:00:00+01:00 -> 2026-12-25T00:00:00.000Z' ] });

    // NUTS codes in upper case and their ordinal order; an address with its country by its alpha-3 code.
    version('version-held-nuts-lower-case',       HELD, 'DE*GEF*P1 names the NUTS code de1, in lower case, which WWCP_POI3 writes in upper case.',
            notHeld(`${pool1}/nutsCodes/0`, holds('"DE1"')),                                    [ { op: 'add', path: `${pool1}/nutsCodes`, value: [ 'de1' ] } ]);
    version('version-held-nuts-out-of-order',     HELD, 'DE*GEF*P1 names the NUTS codes DE1 and AT1, in this order, not their ordinal one.',
            notHeld(`${pool1}/nutsCodes`, ORDER),                                                [ { op: 'add', path: `${pool1}/nutsCodes`, value: [ 'DE1', 'AT1' ] } ]);
    const address   = (id, description, reason, more) =>
        version(id, HELD, `DE*GEF*P1 has an address ${description}.`, reason,
                [ { op: 'add', path: `${pool1}/address`, value: { street: 'Main', postalCode: '07745', city: { en: 'Jena' }, country: 'DEU', ...more } } ]);
    address('version-held-country-alpha-2',       'in the country DE, by its alpha-2 code, which Styx writes by its alpha-3 code DEU',
            notHeld(`${pool1}/address/country`, holds('"DEU"')),                                { country: 'DE' });
    address('version-read-country-unknown',       'in the country XYZ, which is none',
            "Invalid address: Invalid 'country'!",                                               { country: 'XYZ' });
    address('version-held-street-untrimmed',      "of the street ' Main ', with spaces around it, which Styx writes trimmed",
            notHeld(`${pool1}/address/street`, holds('"Main"')),                                { street: ' Main ' });
    address('version-held-official-language-upper-case', 'of the official language DE, in upper case, which Styx writes in lower case',
            notHeld(`${pool1}/address/officialLanguages/0`, holds('"de"')),                     { officialLanguages: [ 'DE' ] });
    address('version-held-address-property-unknown', 'naming the property x, which Styx does not write',
            notHeld(`${pool1}/address/x`, LEAVES),                                               { x: 1 });

    // ---- Charging tariff offers of an operator must not overlap (9.4): covering one EVSE, for some of the same sessions,
    //      at some of the same times in the time zone of the EVSE's charging pool.
    const OFFERS   = `${SPEC}, 9.4`;
    quoted(SPEC, '**No overlap.** Two offers of one owner overlap where they cover the same EVSE, for sessions both apply', 'when two offers of one owner overlap');
    const WHERE    = [ 'EVSEGroupIds', 'chargingStationGroupIds', 'chargingPoolGroupIds', 'chargingStationOperatorIds' ];
    const offer    = (id, more = {}) => ({ '@id': id, name: { en: id }, discount: { percent: 10 }, ...(WHERE.some(property => property in more) ? {} : { EVSEGroupIds: [ 'DE*GEF*EG_AC' ] }), ...more, ...meta });
    const weekly   = (day, begin, end) => ({ '24/7': false, regularOpenings: [ { [day]: [ { begin, end } ] } ] });
    const overlap  = (first, second, evse = 'DE*GEF*E2*1') =>
        ofOperator(`The charging tariff offers '${first}' and '${second}' of the operator 'DE*GEF' overlap at the EVSE '${evse}': they must not cover the same EVSE for the same sessions at the same times!`);
    const offering = (id, description, reason, offers, timeZone) =>
        version(id, OFFERS, `DE*GEF offers ${description}.`, reason,
                timeZone === undefined ? [] : pools.map(pool => ({ op: 'add', path: `${pool}/timeZone`, value: timeZone })), richer(parts => { parts.offers = offers; }));

    offering('version-offers-overlap',            'a and b, both of a discount of 10 percent at its AC EVSEs, at all times',
             overlap('a', 'b'),                    [ offer('a'), offer('b') ]);
    offering('version-offers-overlap-by-operator', 'a at its DC EVSEs and b at all of its EVSEs, by the operator: they overlap at the first DC EVSE in the ordinal order',
             overlap('a', 'b', 'DE*GEF*E1*1'),    [ offer('a', { EVSEGroupIds: [ 'DE*GEF*EG_DC' ] }), offer('b', { chargingStationOperatorIds: [ 'DE*GEF' ] }) ]);
    offering('version-offers-overlap-by-pool-group', 'a at its AC EVSEs and b at the charging pools of the group DE*GEF*PG_ALL, DE*GEF*P1 with its AC EVSEs among them',
             overlap('a', 'b'),                    [ offer('a'), offer('b', { chargingPoolGroupIds: [ 'DE*GEF*PG_ALL' ] }) ]);
    offering('version-offers-overlap-ordinal',    'z, B and a at its AC EVSEs: the first pair in the ordinal order of the offers is B and a',
             overlap('B', 'a'),                    [ offer('z'), offer('B'), offer('a') ]);
    offering('version-offers-overlap-sessions',   'a for ad hoc sessions and b for all sessions',
             overlap('a', 'b'),                    [ offer('a', { sessions: 'adHoc' }), offer('b') ]);
    offering('version-offers-overlap-providers',  'a for contracts of DE-ABC and DE-GDF and b for contracts of DE*GDF, the same provider in another spelling',
             overlap('a', 'b'),                    [ offer('a', { sessions: 'contract', eMobilityProviderIds: [ 'DE-ABC', 'DE-GDF' ] }), offer('b', { sessions: 'contract', eMobilityProviderIds: [ 'DE*GDF' ] }) ]);
    offering('version-offers-overlap-validity',   'a until 2026-11-01T00:00:00.000Z and b from it: both inclusive',
             overlap('a', 'b'),                    [ offer('a', { notAfter: '2026-11-01T00:00:00.000Z' }), offer('b', { notBefore: '2026-11-01T00:00:00.000Z' }) ]);
    offering('version-offers-overlap-opening-times', 'a on Mondays from 08:00 to 12:00 and b from 11:59 to 13:00',
             overlap('a', 'b'),                    [ offer('a', { openingTimes: weekly('monday', '08:00', '12:00') }), offer('b', { openingTimes: weekly('monday', '11:59', '13:00') }) ]);
    offering('version-offers-overlap-time-zone',  'a on Monday, 2 November 2026, from 06:00 to 06:59:59.999 UTC and b on Mondays from 07:30 to 09:00, its charging pools in the time zone Europe/Berlin, where a is from 07:00 to 08:00',
             overlap('a', 'b'),                    [ offer('a', { notBefore: '2026-11-02T06:00:00.000Z', notAfter: '2026-11-02T06:59:59.999Z' }), offer('b', { openingTimes: weekly('monday', '07:30', '09:00') }) ], 'Europe/Berlin');
    offering('version-offers-overlap-daylight-saving', 'a on 29 March 2026 from 01:00 to 01:10 UTC, 03:00 to 03:10 in Berlin, and b on Sundays from 02:15 to 03:05, its charging pools in the time zone Europe/Berlin, which skips 02:00 to 03:00 that day: a local time it skips is the first one after it',
             overlap('a', 'b'),                    [ offer('a', { notBefore: '2026-03-29T01:00:00.000Z', notAfter: '2026-03-29T01:10:00.000Z' }), offer('b', { openingTimes: weekly('sunday', '02:15', '03:05') }) ], 'Europe/Berlin');
    offering('version-offers-overlap-exceptional-closing', 'a 24/7 but for an exceptional closing from 1 to 2 November 2026, and b from 1 November 2026 to 2 November 2026, 00:00, both inclusive: the end of the closing',
             overlap('a', 'b'),                    [ offer('a', { openingTimes: { '24/7': true, exceptionalClosings: [ '2026-11-01T00:00:00.000Z -> 2026-11-02T00:00:00.000Z' ] } }),
                                                     offer('b', { notBefore: '2026-11-01T00:00:00.000Z', notAfter: '2026-11-02T00:00:00.000Z' }) ]);

    // ---- The time zone of a charging pool or charging pool template (9.4): one of a region of the IANA time zone
    //      database, as it writes it, which the reader knows - refused otherwise, not taken as UTC. Only names every
    //      platform of both harnesses refuses alike: none a database of one knows and of another not, e.g.
    //      America/Ciudad_Juarez, which .NET on Windows does not find. WWCP_POI.TS took them all before `9cc620a` (D17, fixed).
    quoted(SPEC, '**Time zones.** The `timeZone` of a charging pool or of a charging pool template is a time zone of the IANA', 'which time zones a charging pool names');
    const zoned = (id, description, owner, timeZone, path, rich) =>
        refuse({ id, kind: 'version', basis: OFFERS,
                 description: rich === undefined ? `${description}.` : `${description}. (QA with an entity of every kind WWCP_POI3 reads)`,
                 reason: `The time zone '${timeZone}' of ${owner} is no time zone of a region of the IANA time zone database this reader knows!`,
                 document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...(rich ?? []), { op: 'add', path, value: timeZone } ]) });
    const poolZoned = (id, description, timeZone) =>
        zoned(id, `DE*GEF*P1 in the time zone ${timeZone}, ${description}`, "the charging pool 'DE*GEF*P1'", timeZone, `${pool1}/timeZone`);

    poolZoned('version-time-zone-abbreviation',       'an abbreviation without a region, which .NET finds on Linux and not on Windows',   'CET');
    poolZoned('version-time-zone-utc',                'without a region: a charging pool without a time zone is in UTC',                  'UTC');
    poolZoned('version-time-zone-etc',                'of the area Etc of the database, no region of it',                                  'Etc/GMT-1');
    poolZoned('version-time-zone-backward',           'an older name of the database outside its regions',                                 'US/Eastern');
    poolZoned('version-time-zone-windows',            'the name of Windows for Europe/Berlin',                                             'W. Europe Standard Time');
    poolZoned('version-time-zone-lower-case',         'Europe/Berlin in lower case, which .NET finds on Windows, as Europe/Berlin',         'europe/berlin');
    poolZoned('version-time-zone-place-upper-case',   'Europe/Berlin with its place in upper case',                                        'Europe/BERLIN');
    poolZoned('version-time-zone-unknown',            'of the region Europe, a place the database does not know',                          'Europe/Atlantis');
    poolZoned('version-time-zone-region-unknown',     'of a region the database does not have',                                            'Mars/Olympus');
    zoned('version-time-zone-template', 'The charging pool template DE*GEF*PT_STD in the time zone CET, an abbreviation without a region',
          "the charging pool template 'DE*GEF*PT_STD'", 'CET', `${gefAt}/chargingPoolTemplates/0/timeZone`, richer());

    // ---- The public keys of energy meters: a DER encoded SubjectPublicKeyInfo of a key BouncyCastle makes, identified by
    //      its SHA-256, its certificates DER encoded, the first of the key, each one issued by the next one. Those of the
    //      tests of WWCP_POI.TS, made by BouncyCastle 2.7.0, checked here with node:crypto.
    const KEYS     = doc('EnergyMeter');
    const KEYS_TS  = 'libs/WWCP_POI.TS/tests/measurementPublicKey.test.ts';
    quoted(SPEC, '`publicKeys` (`{@id, key, certificateChain?}`, the DER encoded SubjectPublicKeyInfo, identified by its', 'how an energy meter names its public keys');
    const SPKI     = 'A measurement public key must be a SubjectPublicKeyInfo: ';
    const b64      = (bytes) => Buffer.from(bytes).toString('base64');
    const fromTS   = (name, base64) => quoted(KEYS_TS, `${name}'${base64}'`, `the ${name.trim() || 'certificate'} of BouncyCastle`) && Buffer.from(base64, 'base64');
    const qaKey    = Buffer.from(at(qa, `${meterKey}/key`), 'base64');
    const rsa      = fromTS('rsa: ', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm6wivJCf0zESTY9v9RIe97vL+cyGGPzSPxxQ6OQsbS58/cxDAH/8rLKgjXuol7mETODYO9wXqd72amyRIofXglW7cYaThXvhsPwY3svY7kXHHh0hW9qmrFN39blcNrlgUl2dS9G2TjIo7OMU6t2OpMaOE0LR9F3wNAOkvfVFRNuMFezvxJSfXyvQ/f8wVLbXBINxhXgr8sC7Gen5ksbjEQ5aAJ9b8UaLCPFDZ3A0cM4tgUDD7A7Wib4qqUgx47Lq2PjtyaodifCgcILDfnSo8iKma1+wxx5JPkuWDW67py37/qaxPcyPXag+Qy8hAfVHKs8DsBJMJAwD+v0/aIOhswIDAQAB');
    const meter    = fromTS('meter: ', 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg6ro/u9xb4/gjYr7/C2UYyJGq41tJLNNZwBkRF4dNJYioh6GCHFgl7N8kRkTalPircRJ53dn2G94kUnDzaLN3w==');
    const chain    = [ fromTS('    ', 'MIIBNDCBu6ADAgECAgMBwv0wCgYIKoZIzj0EAwMwFDESMBAGA1UEAwwJQXV0aG9yaXR5MB4XDTI2MTEwMjAwMDAwMFoXDTMxMTEwMzAwMDAwMFowEjEQMA4GA1UEAwwHbWV0ZXItMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIOq6P7vcW+P4I2K+/wtlGMiRquNbSSzTWcAZEReHTSWIqIehghxYJezfJEZE2pT4q3ESed3Z9hveJFJw82izd8wCgYIKoZIzj0EAwMDaAAwZQIwRayE1ArFO1XjIkXbGlWt8XoZFm4yeE1djLDxMJ+qWyf6pnjCgj16uSLpmFkh8FV1AjEA4qhgtAWHB8bsZ+mSKEYKcvNqbrV6CBUzV9B/BXYEKwAQblblmmk/gO3CG44Eknp+'),
                       fromTS('    ', 'MIIBaTCB76ADAgECAgMHif8wCgYIKoZIzj0EAwMwFDESMBAGA1UEAwwJQXV0aG9yaXR5MB4XDTI2MTEwMjAwMDAwMFoXDTMxMTEwMzAwMDAwMFowFDESMBAGA1UEAwwJQXV0aG9yaXR5MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAErUe8U7o8VAfguQLI6SKb4yM9ZsFI6nfgpaUh3EiCUuPnYO0nxiSGWNey5yPycxHC78fPauLIh9MXwtlv3aJFg/a9DCO326dHEOLgX2RiMn/ckygkR/3sti3Jp8ZvRnBpoxMwETAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMDA2kAMGYCMQCN+WzAHTqV5iSkLydyxBlsn0hruh2VY7gfsdeFj57d5oLIrOkAolBvD9qJsKAtpqoCMQDYMQYa7Bb/DKFyNgrQFFOghaXJGBqoL0Ek5gQfYFWlx1B+6hsvL1rYkmeYGzYDHDk=') ];

    // The keys as node:crypto reads them, the chain issued as it says: the meter key's certificate by the authority.
    const [ certificate, authority ] = chain.map(der => new X509Certificate(der));
    const spkiOf   = (key) => createPublicKey({ key, format: 'der', type: 'spki' }).export({ format: 'der', type: 'spki' });
    if (sha256(qaKey) !== at(qa, `${meterKey}/@id`) || qaKey.length !== 91 || qaKey[26] !== 0x04 || !spkiOf(qaKey).equals(qaKey))
        fail(`QA.json: the public key of the energy meter of DE*GEF*E1*1 is no uncompressed P-256 key identified by its SHA-256`);
    if (!spkiOf(rsa).equals(rsa) || !rsa.subarray(-5).equals(Buffer.from([ 0x02, 0x03, 0x01, 0x00, 0x01 ])))
        fail(`${KEYS_TS}: the RSA key is no key of the exponent 65537`);
    if (!certificate.publicKey.export({ format: 'der', type: 'spki' }).equals(meter) || !certificate.checkIssued(authority) || !certificate.verify(authority.publicKey) || !authority.verify(authority.publicKey))
        fail(`${KEYS_TS}: the certificate of the meter key is not of it, or not issued by the authority`);

    const meterKeyOf = (id, description, reason, key, more = {}) =>
        version(id, KEYS, `The public key of the energy meter of DE*GEF*E1*1 ${description}.`, reason,
                [ { op: 'replace', path: meterKey, value: { '@id': sha256(key), key: b64(key), ...more } } ]);
    const changed    = (key, change) => { const copy = Buffer.from(key); change(copy); return copy; };

    version('version-meter-key-without-key',      KEYS, 'The public key of the energy meter of DE*GEF*E1*1 without its key.',
            'A measurement public key needs its identification and its key!',                  [ { op: 'remove', path: `${meterKey}/key` } ]);
    version('version-meter-key-id-not-its-digest', KEYS, 'The public key of the energy meter of DE*GEF*E1*1 identified by its SHA-256 in upper case.',
            `The identification '${sha256(qaKey).toUpperCase()}' of a measurement public key is not the SHA-256 '${sha256(qaKey)}' of its key!`,
            [ { op: 'replace', path: `${meterKey}/@id`, value: sha256(qaKey).toUpperCase() } ]);
    meterKeyOf('version-meter-key-point-not-on-curve', 'its last octet changed, identified anew: a point not on the curve P-256',
               `${SPKI}Invalid point coordinates`,                                            changed(qaKey, key => { key[90] ^= 1; }));
    meterKeyOf('version-meter-key-point-encoding', 'its point of the encoding 5, identified anew: neither compressed, uncompressed nor hybrid',
               `${SPKI}Invalid point encoding 5`,                                             changed(qaKey, key => { key[26] = 5; }));
    meterKeyOf('version-meter-key-not-der',        'of the length of its outer SEQUENCE in the long form, 0x81 0x59, identified anew: BER, not DER',
               'A measurement public key must be DER encoded!',                              Buffer.concat([ Buffer.from([ 0x30, 0x81 ]), qaKey.subarray(1) ]));
    meterKeyOf('version-meter-key-rsa-exponent-even', 'an RSA key of the exponent 65536, identified by its SHA-256',
               `${SPKI}RSA publicExponent is even`,                                          changed(rsa, key => { key[key.length - 1] = 0; }));
    meterKeyOf('version-meter-key-ed25519-small-order', 'an Ed25519 key of the point (0, 1), of the order 1, identified by its SHA-256',
               `${SPKI}invalid public key`,                                                  Buffer.concat([ Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from([ 1 ]), Buffer.alloc(31) ]));
    meterKeyOf('version-meter-key-certificate-not-of-the-key', 'with the certificate chain of another key',
               'The first certificate of a measurement public key must be the one of the key!', qaKey, { certificateChain: chain.map(b64) });
    meterKeyOf('version-meter-key-certificate-not-issued', 'the key of a certificate, with its certificate twice: the first not issued by the second',
               'The certificate 1 of a measurement public key is not issued by the certificate 2!', meter, { certificateChain: [ b64(chain[0]), b64(chain[0]) ] });
    meterKeyOf('version-meter-key-certificate-not-der', 'the key of a certificate, with its certificate followed by a zero octet, and its issuer',
               'The certificate 1 of a measurement public key must be DER encoded!', meter, { certificateChain: [ b64(Buffer.concat([ chain[0], Buffer.from([ 0 ]) ])), b64(chain[1]) ] });

}

/** A JSON pointer as the dotted path WWCP_POI names it in its words, `chargingStationOperators[0].chargingPools[1]`. */
const dottedOf = (pointer) => pointer.split('/').slice(1).reduce((path, token) => /^\d+$/.test(token) ? `${path}[${token}]` : path === '' ? token : `${path}.${token}`, '');

function refusalVectors() {

    const vectors = [];
    const refuse  = (vector) => vectors.push({ expected: 'refused', ...vector });

    // Every patch must name what it changes, and change it.
    const patched = (file, pointer, patch) => {
        const document = at(jsonRun(file), pointer);
        for (const operation of patch) {
            if (operation.op === 'add') continue;
            const before = at(document, operation.path);
            if (operation.op === 'replace' && JSON.stringify(before) === JSON.stringify(operation.value))
                fail(`${file}${pointer}${operation.path}: the patch changes nothing`);
        }
        return { file, pointer, patch };
    };

    const genesis  = jsonRun('published/QA-genesis.json');
    const commit0  = genesis.commit;
    const hexToB64 = (hex) => Buffer.from(hex, 'hex').toString('base64');

    // ---- Commits (5.1, 3.1): their @id is the digest of their content.
    refuse({ id: 'commit-revision',           kind: 'commit', reason: `The commit identification '${commit0['@id']}' is not the one of its content`, basis: `${SPEC}, 5.1`, description: 'The revision of the genesis commit changed: its @id is no longer the digest of its content.',            document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/revision', value: 1 } ]) });
    refuse({ id: 'commit-id',                 kind: 'commit', reason: `The commit identification '${'0'.repeat(64)}' is not the one of its content, '${commit0['@id']}'!`, basis: `${SPEC}, 5.1`, description: 'Another @id.',                                                                                           document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/@id', value: '0'.repeat(64) } ]) });
    refuse({ id: 'commit-id-uppercase',       kind: 'commit', reason: "Missing or invalid commit identification!", basis: `${SPEC}, 5.1`, description: 'The @id in uppercase hexadecimal digits: identifications are lowercase.',                                 document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/@id', value: commit0['@id'].toUpperCase() } ]) });
    refuse({ id: 'commit-etag-base64',        kind: 'commit', reason: "must be written in hex, not in 'base64'", basis: `${SPEC}, 3.1`, description: 'An ETag of a commit in base64: commits write ETags in hex, a reader refuses others.',                    document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/eTags/0', value: [ 'json', 'sha256', 'base64', hexToB64(commit0.eTags[0][3]) ] } ]) });
    refuse({ id: 'commit-etag-uppercase',     kind: 'commit',
             reason: 'A sha256 digest requires 64 lowercase hexadecimal digits.', basis: `${SPEC}, 3.1`, description: 'An ETag digest of a commit in uppercase hex.',                                                          document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/eTags/0/3', value: commit0.eTags[0][3].toUpperCase() } ]) });
    refuse({ id: 'commit-without-tree',       kind: 'commit', reason: "commit requires the json, cbor and effectiveTree ETags of its version", basis: `${SPEC}, 5.1, 8.3`, description: 'A commit without its effectiveTree ETag.',                                                      document: patched('published/QA-genesis.json', '/commit', [ { op: 'remove', path: '/eTags/2' } ]) });
    refuse({ id: 'commit-context',            kind: 'commit', reason: "must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3'!", basis: `${SPEC}, 1.1`, description: 'Another JSON-LD context.',                                                                               document: patched('published/QA-genesis.json', '/commit', [ { op: 'add', path: '/@context', value: 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v2' } ]) });
    refuse({ id: 'commit-etag-algorithm',     kind: 'commit',
             reason: 'Unsupported ETag hash algorithm.', basis: `${SPEC}, 3.1`, description: 'An ETag of an algorithm POI does not know.',                                                            document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/eTags/0/1', value: 'sha1' } ]) });
    refuse({ id: 'commit-network',            kind: 'commit', reason: `The commit identification '${commit0['@id']}' is not the one of its content`, basis: `${SPEC}, 5.1`, description: 'Another roaming network.',                                                                               document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/roamingNetworkId', value: 'QB' } ]) });
    // A genesis commit has revision 0 (D30): of revision 1 and identified anew by its content, so that it is refused for
    // its revision, not its identification. WWCP_POI3 reads it, and starts a history of it at revision 1.
    if (identificationOf(commit0, 'sha256') !== commit0['@id'])
        fail('published/QA-genesis.json: its commit is not identified as this script identifies a genesis');
    quoted(SPEC, '0 for a genesis commit', 'that a genesis commit has revision 0');
    refuse({ id: 'commit-genesis-revision-not-zero', kind: 'commit', reason: 'A genesis commit must have revision 0!', basis: `${SPEC}, 5.1`,
             description: 'The genesis commit of revision 1, identified anew by its content: a genesis commit has revision 0.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/revision', value: 1 },
                                                                         { op: 'replace', path: '/@id',      value: identificationOf({ ...commit0, revision: 1 }, 'sha256') } ]) });

    // ---- Signatures of commits and checkpoints (5.4): read in one form only, its own properties, the signer a text, none
    //      of them empty, and embedded in a commit or checkpoint without a JSON-LD context (WWCP_POI b43ff1a, refused in the
    //      words of WWCP_POI.TS since 7c6f91c). They are no part of what identifies a commit or checkpoint, so that only the
    //      signature is refused.
    quoted(SPEC, 'A reader MUST refuse a signature naming another property, whatever else it names being signed by nobody, a `signer`', 'the one form of a commit or checkpoint signature of 5.4');
    const SIGNATURE_BASIS = `${SPEC}, 5.4`;
    const signed0 = commit0.signatures?.[0] ?? fail('published/QA-genesis.json: its commit is not signed');
    if (typeof signed0.signer !== 'string' || !/\.\d{3}Z$/.test(signed0.signedAt))
        fail('published/QA-genesis.json: the first signature of its commit names no signer, or not its signedAt with milliseconds');

    refuse({ id: 'commit-signature-other-property',  kind: 'commit', basis: SIGNATURE_BASIS, reason: "A signature of a commit must not name the property 'comment'!",
             description: 'A signature of the genesis commit naming a property of its own besides those of a signature: whatever else it names is signed by nobody.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'add', path: '/signatures/0/comment', value: 'signed by nobody' } ]) });
    refuse({ id: 'commit-signature-context',         kind: 'commit', basis: SIGNATURE_BASIS, reason: "A signature of a commit must not name the property '@context'!",
             description: 'A signature of the genesis commit naming the JSON-LD context of commit signatures: embedded in a commit, a signature names none, though on its own it may.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'add', path: '/signatures/0/@context', value: CONTEXTS.commitSignature } ]) });
    refuse({ id: 'commit-signature-signer-number',   kind: 'commit', basis: SIGNATURE_BASIS, reason: 'The signer of a signature of a commit must be a text!',
             description: 'A signature of the genesis commit naming its signer as a number.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/signatures/0/signer', value: 1 } ]) });
    refuse({ id: 'commit-signature-role-blank',      kind: 'commit', basis: SIGNATURE_BASIS, reason: 'The role of a signature of a commit must not be empty!',
             description: 'A signature of the genesis commit in the role " ": a role of nothing is refused when read, before anything counts it.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/signatures/0/role', value: ' ' } ]) });
    refuse({ id: 'commit-signature-signedAt-seconds', kind: 'commit', basis: SIGNATURE_BASIS, reason: 'The signedAt of a signature of a commit',
             description: 'A signature of the genesis commit with its signedAt without milliseconds: it is signed as text, written as yyyy-MM-ddTHH:mm:ss.fffZ.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'replace', path: '/signatures/0/signedAt', value: signed0.signedAt.replace(/\.\d{3}Z$/, 'Z') } ]) });
    refuse({ id: 'commit-signature-genesis-changeSetSignatures', kind: 'commit', basis: SIGNATURE_BASIS, reason: "A signature of a genesis commit must not name the property 'changeSetSignatures'!",
             description: 'A signature of the genesis commit naming changeSetSignatures: a genesis commit has no change set.',
             document: patched('published/QA-genesis.json', '/commit', [ { op: 'add', path: '/signatures/0/changeSetSignatures', value: [] } ]) });

    // ---- Change sets (4, 5.2): identified by their content, naming only what they were rebased from, with changes
    //      (csharp-review 4). The commit of each is identified anew, so that only its change set is refused.
    const contentId   = (changeSet) => sha256(utf8(canonical({ ...without(changeSet, '@id', 'signatures'), '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/changeSet/v3' })));
    const commitIdOf  = (commit)    => (commit['@id'].length === 128 ? sha512 : sha256)(utf8(canonical({ ...without(commit, '@id', 'signatures', 'changeSet'),
                                                                                                         '@context':  'https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3',
                                                                                                         changeSet:   without(commit.changeSet, 'signatures', '@context') })));

    const commitN     = parseRaw(readRun('published/QA-commit.json'));
    const otherN      = parseRaw(readRun('published/QA-commits-since-genesis.json'))[0].changeSet;

    if (contentId(commitN.changeSet) !== commitN.changeSet['@id'] || contentId(otherN) !== otherN['@id'] || commitIdOf(commitN) !== commitN['@id'])
        fail('the change sets and the commit of the run are not identified as this script identifies them');

    // The change set of the commit changed as given, identified anew by its content unless it names its @id, and its commit
    // identified anew.
    const changeSetPatch = (changes, changeSetId, commit = commitN) => {
        const changeSet = { ...commit.changeSet, ...changes };
        const id        = changeSetId ?? contentId(changeSet);
        return [ ...Object.entries(changes).map(([ property, value ]) => ({ op: property in commit.changeSet ? 'replace' : 'add', path: `/changeSet/${property}`, value })),
                 { op: 'replace', path: '/changeSet/@id', value: id },
                 { op: 'replace', path: '/@id',           value: commitIdOf({ ...commit, changeSet: { ...changeSet, '@id': id } }) } ];
    };

    refuse({ id: 'changeSet-id',              kind: 'commit', reason: "is not identified by its content", basis: `${SPEC}, 4, 5.2`, description: 'The change set of a commit has the @id of another change set of the run, its commit identified anew: a change set is identified by its content, nobody names another one with its @id (csharp-review 4).', document: patched('published/QA-commit.json', '', changeSetPatch({}, otherN['@id'])) });
    refuse({ id: 'changeSet-rebasedFrom',     kind: 'commit', reason: "not the change set it was rebased from with these ETags", basis: `${SPEC}, 4, 5.2`, description: 'The change set of a commit names another change set of the run, with its ETags, as the one it was rebased from, identified anew by its content: it was not rebased from it (csharp-review 4).', document: patched('published/QA-commit.json', '', changeSetPatch({ metadata: { rebasedFrom: [ { '@id': otherN['@id'], beforeETags: otherN.beforeETags, afterETags: otherN.afterETags } ] } })) });
    refuse({ id: 'changeSet-without-changes', kind: 'commit', reason: "has no changes: it would change nothing!", basis: `${SPEC}, 4, 5.2`, description: 'The change set of a commit with one parent without changes, identified anew by its content: it would change nothing.', document: patched('published/QA-commit.json', '', changeSetPatch({ changes: [] })) });
    refuse({ id: 'changeSet-merge-id',        kind: 'commit', reason: "is identified as the change set of a merge, which only a merge commit has!", basis: `${SPEC}, 4, 5.2, 5.3`, description: 'The change set of a commit with one parent named as the change set of a merge, which only a merge commit has.', document: patched('published/QA-commit.json', '', changeSetPatch({}, 'merge-' + '0'.repeat(32))) });

    // Rebased with a change naming no old value: only old values tell that a change set committed meanwhile changed what it
    // changes, which the rebase would have overwritten (csharp-review 12). It names the change set it was rebased from
    // rightly, with the ETags of another change set of the run, so that only the missing old value is refused. The commit is
    // the last one of epoch 2 that changes what is there: the head commit only adds since example A14.
    const commitsToHead    = parseRaw(readRun('proofs/QA-epoch-2-commits-to-head.json'));
    const changing         = commitsToHead.findLastIndex(commit => commit.changeSet.changes.some(change => 'oldValue' in change && change.kind !== 'Add' && change.kind !== 'AddElement'));
    const commitU          = commitsToHead[changing] ?? fail('proofs/QA-epoch-2-commits-to-head.json: no change of a change set names an old value');

    if (contentId(commitU.changeSet) !== commitU.changeSet['@id'] || commitIdOf(commitU) !== commitU['@id'])
        fail('the commit of the run that changes what is there is not identified as this script identifies it');

    const withoutOldValues = commitU.changeSet.changes.map(change => without(change, 'oldValue'));
    const rebasedOriginal  = { ...commitU.changeSet, changes: withoutOldValues, beforeETags: otherN.beforeETags, afterETags: otherN.afterETags };

    refuse({ id: 'changeSet-rebased-without-old-value', kind: 'commit', basis: `${SPEC}, 4; csharp-review 12`, reason: 'which was rebased, has no old value',
             description: 'The change set of a commit without the old value of its change, naming the change set it was rebased from rightly, identified anew: a rebase without old values may have overwritten a concurrent change.',
             document: patched('proofs/QA-epoch-2-commits-to-head.json', `/${changing}`, changeSetPatch({ changes: withoutOldValues, metadata: { rebasedFrom: [ { '@id': contentId(rebasedOriginal), beforeETags: otherN.beforeETags, afterETags: otherN.afterETags } ] } }, undefined, commitU)) });

    // ---- Checkpoints (10.1): their @id is the digest of their content.
    refuse({ id: 'checkpoint-sequence',       kind: 'checkpoint', reason: `The checkpoint identification '${jsonRun('published/QA-checkpoint-1.json')['@id']}' is not the one of its content`, basis: `${SPEC}, 10.1`, description: 'Another sequence.',                                                                            document: patched('published/QA-checkpoint-1.json', '', [ { op: 'replace', path: '/sequence', value: 2 } ]) });
    refuse({ id: 'checkpoint-previous',       kind: 'checkpoint', reason: `The checkpoint identification '${jsonRun('published/QA-checkpoint-1.json')['@id']}' is not the one of its content`, basis: `${SPEC}, 10.1`, description: 'Another previous checkpoint.',                                                                 document: patched('published/QA-checkpoint-1.json', '', [ { op: 'replace', path: '/previousId', value: '0'.repeat(64) } ]) });
    refuse({ id: 'checkpoint-commits-root',   kind: 'checkpoint', reason: `The checkpoint identification '${jsonRun('published/QA-checkpoint-1.json')['@id']}' is not the one of its content`, basis: `${SPEC}, 10.1`, description: 'Another root of its commits.',                                                                 document: patched('published/QA-checkpoint-1.json', '', [ { op: 'replace', path: '/commits/@merkleRoot', value: '0'.repeat(64) } ]) });
    refuse({ id: 'checkpoint-epoch',          kind: 'checkpoint',
             reason: "Missing or invalid 'epoch'!", basis: `${SPEC}, 10.1, 11`, description: 'A checkpoint of epoch 1 without "epoch": its @id is calculated with it (csharp-review 11).', document: patched('published/QA-checkpoint-1.json', '', [ { op: 'remove', path: '/epoch' } ]) });

    // ---- Signatures of checkpoints (5.4, 10.2), as those of commits.
    if (typeof jsonRun('published/QA-checkpoint-1.json').signatures?.[0]?.signer !== 'string')
        fail('published/QA-checkpoint-1.json: its first signature names no signer');

    refuse({ id: 'checkpoint-signature-other-property', kind: 'checkpoint', basis: `${SPEC}, 5.4, 10.2`, reason: "A signature of a checkpoint must not name the property 'comment'!",
             description: 'A signature of the checkpoint naming a property of its own besides those of a signature: whatever else it names is signed by nobody.',
             document: patched('published/QA-checkpoint-1.json', '', [ { op: 'add', path: '/signatures/0/comment', value: 'signed by nobody' } ]) });
    refuse({ id: 'checkpoint-signature-context',        kind: 'checkpoint', basis: `${SPEC}, 5.4, 10.2`, reason: "A signature of a checkpoint must not name the property '@context'!",
             description: 'A signature of the checkpoint naming the JSON-LD context of checkpoint signatures: embedded in a checkpoint, a signature names none.',
             document: patched('published/QA-checkpoint-1.json', '', [ { op: 'add', path: '/signatures/0/@context', value: CONTEXTS.checkpointSignature } ]) });
    refuse({ id: 'checkpoint-signature-signer-number',  kind: 'checkpoint', basis: `${SPEC}, 5.4, 10.2`, reason: 'The signer of a signature of a checkpoint must be a text!',
             description: 'A signature of the checkpoint naming its signer as a number.',
             document: patched('published/QA-checkpoint-1.json', '', [ { op: 'replace', path: '/signatures/0/signer', value: 1 } ]) });

    // ---- Versions (3.1): the eTags a roaming network lists are the ETags of its content.
    refuse({ id: 'version-name',              kind: 'version', reason: "The ETags of the roaming network 'QA' do not match its content", basis: `${SPEC}, 3.1`, description: 'The name of the network changed, its eTags not: they no longer are those of its content.',   document: patched('published/QA-genesis.json', '/roamingNetwork', [ { op: 'replace', path: '/name/en', value: 'Quality Assurance!' } ]) });
    refuse({ id: 'version-etag',              kind: 'version', reason: "The ETags of the roaming network 'QA' do not match its content", basis: `${SPEC}, 3.1`, description: 'One ETag it lists is another.',                                                                 document: patched('published/QA-genesis.json', '/roamingNetwork', [ { op: 'replace', path: '/eTags/1', value: [ 'cbor', 'sha256', 'hex', '0'.repeat(64) ] } ]) });
    refuse({ id: 'version-context',           kind: 'version', reason: "The JSON-LD context of the roaming network 'QA' must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1'!", basis: `${SPEC}, 3.1`, description: 'Another JSON-LD context.',                                                                       document: patched('published/QA-genesis.json', '/roamingNetwork', [ { op: 'replace', path: '/@context', value: 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/v2' } ]) });

    // ---- Versions: identifications unique within the roaming network, not only within their party, compared without
    //      case (RoamingNetwork.cs, DuplicateGridConnectionPoint to DuplicateEnergyMeterTemplate). The head of the run with
    //      one of them named twice by a party added without keys, without its eTags, so that only the identification is
    //      refused; the refusal names it (`reason`), as both implementations word it.
    const qa        = jsonRun('published/QA.json');
    const created   = qa.created;
    const gef       = qa.chargingStationOperators.find(operator => operator['@id'] === 'DE*GEF') ?? fail('QA.json: no charging station operator DE*GEF');
    const release   = qa.transparencySoftwareManufacturers?.[0]?.transparencySoftware?.[0]  ?? fail('QA.json: no transparency software release');
    const ptb       = qa.conformityAssessmentBodies?.find(body => body['@id'] === 'PTB')    ?? fail('QA.json: no conformity assessment body PTB');
    const has       = (entities, id) => (entities ?? []).some(entity => entity['@id'] === id) || fail(`QA.json: no ${id}`);
    const twice     = (id, basis, description, reason, patch) =>
                          refuse({ id, kind: 'version', basis, description, reason, document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...patch ]) });

    // ---- The URLs of the copies of a roaming network (2; WWCP_POI `c1b641b`): 1 to 16 absolute https URLs of it,
    //      ~/RNs/{RN_Id}, each once, of at most 512 characters, without user information, a query, a fragment or a
    //      trailing slash, written as the content holds them; read after its tree hash algorithms, before its operator.
    if (JSON.stringify(qa.urls) !== JSON.stringify([ 'https://alpha.example/RNs/QA', 'https://beta.example/RNs/QA', 'https://gamma.example/RNs/QA' ]) || qa.operator['@id'] !== 'OCC' || qa.operator.minConsensus !== 2)
        fail('QA.json: no longer of the three URLs of its copies, its operator OCC of a quorum of two');
    {
        const URLS      = `${SPEC}, 2; WWCP_POI c1b641b`;
        const NETWORK   = "the roaming network 'QA'";
        const ALPHA     = 'https://alpha.example/RNs/QA';
        const NO_COPY   = 'is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!';
        const urls      = (id, description, value, reason, more = []) =>
                              twice(`version-urls-${id}`, URLS, description, reason, [ { op: 'replace', path: '/urls', value }, ...more ]);

        urls('no-array',           'QA names its URLs as one text, not as an array.',                         ALPHA,                                     `The 'urls' of ${NETWORK} must be a JSON array of URLs!`);
        urls('none',               'QA names its URLs as an empty array: none are left out.',                 [],                                        `The 'urls' of ${NETWORK} must name at least one URL, or be left out!`);
        urls('seventeen',          'QA names 17 URLs: at most 16.',                                           Array.from({ length: 17 }, (_, index) => `https://h${index}.example/RNs/QA`),
                                                                                                                                                         `The 'urls' of ${NETWORK} must name at most 16 URLs, not 17!`);
        urls('number',             'QA names a number among its URLs.',                                       [ 1 ],                                     `The 'urls' of ${NETWORK} must name absolute URLs, not '1'!`);
        urls('no-url',             'QA names a host with an underscore, no URL.',                             [ 'https://alpha_example/RNs/QA' ],        `The 'urls' of ${NETWORK} must name absolute URLs, not 'https://alpha_example/RNs/QA'!`);
        urls('twice',              'QA names a URL twice.',                                                   [ ALPHA, ALPHA ],                          `The 'urls' of ${NETWORK} must not name a URL twice!`);
        urls('too-long',           'QA names a URL of 513 characters: at most 512.',                          [ `https://${'a'.repeat(40)}.example/${'p'.repeat(449)}/RNs/QA` ],
                                                                                                                                                         `A URL of ${NETWORK} has 513 characters, more than 512!`);
        urls('http',               'QA names a URL of the scheme http.',                                      [ 'http://alpha.example/RNs/QA' ],         `The URL 'http://alpha.example/RNs/QA' of ${NETWORK} is no https URL!`);
        urls('user-information',   'QA names a URL with user information.',                                   [ 'https://user@alpha.example/RNs/QA' ],   `The URL 'https://user@alpha.example/RNs/QA' of ${NETWORK} must not name user information!`);
        urls('query',              'QA names a URL with a query.',                                            [ `${ALPHA}?x=1` ],                        `The URL '${ALPHA}?x=1' of ${NETWORK} ${NO_COPY}`);
        urls('fragment',           'QA names a URL with an empty fragment.',                                  [ `${ALPHA}#` ],                           `The URL '${ALPHA}#' of ${NETWORK} ${NO_COPY}`);
        urls('trailing-slash',     'QA names a URL ending with a slash.',                                     [ `${ALPHA}/` ],                           `The URL '${ALPHA}/' of ${NETWORK} ${NO_COPY}`);
        urls('of-no-network',      'QA names a URL without the path of a roaming network.',                   [ 'https://alpha.example' ],               `The URL 'https://alpha.example' of ${NETWORK} ${NO_COPY}`);
        urls('path-in-lower-case', 'QA names a URL whose path is /rns/QA: the path of a roaming network is /RNs.', [ 'https://alpha.example/rns/QA' ],   `The URL 'https://alpha.example/rns/QA' of ${NETWORK} ${NO_COPY}`);
        urls('of-another-network', 'QA names a URL of the roaming network Other.',                            [ 'https://alpha.example/RNs/Other' ],     `The URL 'https://alpha.example/RNs/Other' of ${NETWORK} is one of the roaming network 'Other'!`);
        urls('without-scheme',     'QA names a URL without its scheme: not written as the content holds it.', [ 'alpha.example/RNs/QA' ],                `'urls[0]' is not written as the content holds it: the content holds it as '"${ALPHA}"'!`);
        urls('untrimmed',          'QA names a URL with a space before and after it: not written as the content holds it.', [ ` ${ALPHA} ` ],          "'urls' is not written as the content holds it: the texts of its elements are trimmed!");
        urls('before-its-operator', 'QA names a URL of the scheme http, and its operator a quorum of 9: refused for the URL, read before the operator.', [ 'http://alpha.example/RNs/QA' ],
                                                                                                                                                         `The URL 'http://alpha.example/RNs/QA' of ${NETWORK} is no https URL!`,
             [ { op: 'replace', path: '/operator/minConsensus', value: 9 } ]);
        urls('after-its-tree-hash-algorithms', 'QA names a URL of the scheme http, and the tree hash algorithm md5: refused for the algorithm, read before the URLs.', [ 'http://alpha.example/RNs/QA' ],
                                                                                                                                                         "Unknown tree hash algorithm 'md5'",
             [ { op: 'add', path: '/treeHashAlgorithms', value: [ 'md5' ] } ]);

        // The quorum of the operator fits its keys in every version (4.1): more than half of the holders of its identity
        // keys and of its signing keys, at most as many; a quorum of one is written as none.
        const QUORUM    = `${SPEC}, 4.1; WWCP_POI c1b641b`;
        const OCC       = "the roaming network operator 'OCC'";
        const invalid   = (error) => `The given JSON representation of a roaming network operator is invalid: ${error}`;
        const alone     = jsonRun('published/QA-revision0.json');
        if (alone.operator.identityKeys.length !== 1 || 'minConsensus' in alone.operator)
            fail('QA-revision0.json: no longer QA of AlphaOrg alone, without a quorum');
        const revision0 = (id, description, reason, patch) =>
                              refuse({ id, kind: 'version', basis: QUORUM, description, reason, document: patched('published/QA-revision0.json', '', [ { op: 'remove', path: '/eTags' }, ...patch ]) });

        twice('version-quorum-above-its-holders', QUORUM, 'The operator of QA, of three holders, with a quorum of 9.', invalid(`The minConsensus 9 of ${OCC} needs signing keys of as many holders, not of 3!`),
              [ { op: 'replace', path: '/operator/minConsensus', value: 9 } ]);
        twice('version-quorum-not-more-than-half', QUORUM, 'The operator of QA, of three holders, without its quorum of two: a quorum of one is not more than half of three.', invalid(`The minConsensus 1 of ${OCC} must be more than half of the 3 holders of its signing keys!`),
              [ { op: 'remove', path: '/operator/minConsensus' } ]);
        revision0('version-quorum-of-two-of-one-holder', 'The operator of QA of revision 0, AlphaOrg alone, with a quorum of 2.', invalid(`The minConsensus 2 of ${OCC} needs signing keys of as many holders, not of 1!`),
                  [ { op: 'add', path: '/operator/minConsensus', value: 2 } ]);
        revision0('version-quorum-of-one-written', 'The operator of QA of revision 0, AlphaOrg alone, naming its quorum of 1: a quorum of one is written as none.', "'operator.minConsensus' is not written as the content holds it: the content leaves it out!",
                  [ { op: 'add', path: '/operator/minConsensus', value: 1 } ]);
        revision0('version-quorum-zero', 'The operator of QA of revision 0, AlphaOrg alone, with a quorum of 0.', 'The minConsensus of a roaming network operator must be a whole number from 1 to 255!',
                  [ { op: 'add', path: '/operator/minConsensus', value: 0 } ]);
    }

    has(gef.EVSEGroups,           'DE*GEF*EG_AC');
    has(gef.energyMeterTemplates, 'DE*GEF*EMT_AC');
    has(gef.chargingPools.flatMap(pool => pool.chargingStations).flatMap(station => station.EVSEs).map(evse => evse.energyMeter).filter(Boolean), 'DE*GEF*M1*1');
    has([ release ],                         'GraphDefined:chargy-1.5.0');
    const TSM_GD    = `/transparencySoftwareManufacturers/${qa.transparencySoftwareManufacturers.findIndex(manufacturer => manufacturer['@id'] === 'GraphDefined')}`;
    const CAB_PTB   = `/conformityAssessmentBodies/${qa.conformityAssessmentBodies.findIndex(body => body['@id'] === 'PTB')}`;
    const ptb0042of = (id) => ({ ...ptb.certificates.find(certificate => certificate['@id'] === 'PTB:2026-0042'), '@id': id });
    if (at(qa, `${TSM_GD}/transparencySoftware/0/@id`) !== 'GraphDefined:chargy-1.5.0' || at(qa, `${CAB_PTB}/@id`) !== 'PTB')
        fail('QA.json: the release of GraphDefined or the PTB is not where the vectors patch them');
    has(ptb.certificates,                     'PTB:2026-0042');

    twice('version-twice-group',                 `${SPEC}, 9.3`,
          'The e-mobility provider DE-GEF, of the prefix of the charging station operator DE*GEF, has an EVSE group of the identification of one of the operator, its suffix in lowercase.',
          "The EVSE group 'DE*GEF*EG_ac' must not be given twice in the roaming network",
          [ { op: 'add', path: '/eMobilityProviders', value: [ { '@id': 'DE-GEF', EVSEGroups: [ { '@id': 'DE*GEF*EG_ac', created, lastChange: created } ], created, lastChange: created } ] } ]);

    twice('version-twice-energy-meter',          'libs/WWCP_POI/docs/EnergyMeter.md',
          'A grid connection point of the grid operator DE*NET has an energy meter of the identification of the one of an EVSE of DE*GEF, in lowercase.',
          "The energy meter 'de*gef*m1*1' must not be given twice in the roaming network",
          [ { op: 'add', path: '/gridOperators', value: [ { '@id': 'DE*NET', gridConnectionPoints: [ { '@id': 'connection-1', energyMeter: { '@id': 'de*gef*m1*1', created, lastChange: created } } ], created, lastChange: created } ] } ]);

    twice('version-twice-grid-connection-point', `${SPEC}, 4.1`,
          'Two grid operators have a grid connection point of the same identification, in another case.',
          "The grid connection point 'CONNECTION-1' of the grid operator 'DE*NET' must be unique within the roaming network, but the grid operator 'DE*NE2' has it too",
          [ { op: 'add', path: '/gridOperators', value: [ { '@id': 'DE*NE2', gridConnectionPoints: [ { '@id': 'connection-1' } ], created, lastChange: created },
                                                          { '@id': 'DE*NET', gridConnectionPoints: [ { '@id': 'CONNECTION-1' } ], created, lastChange: created } ] } ]);

    twice('version-twice-energy-meter-template', `${SPEC}, 9.1`,
          'The grid operator DE*NET has an energy meter template of the identification of one of DE*GEF, in lowercase.',
          "The energy meter template 'de*gef*emt_ac' must not be given twice in the roaming network",
          [ { op: 'add', path: '/gridOperators', value: [ { '@id': 'DE*NET', energyMeterTemplates: [ { '@id': 'de*gef*emt_ac', created, lastChange: created } ], created, lastChange: created } ] } ]);

    // An operator indexes its charging stations, EVSEs and energy meters by their identifications and refuses one given
    // twice (WWCP_POI e76e5d0, WWCP_POI.TS 0b6baea): before, WWCP_POI3 took a station in two pools of an operator, or an
    // EVSE in two of its stations, and kept the first - and proofs, price statements and evidence name them by their
    // identifications alone. Each copy is inserted in the ordinal order of its array (2), what it embeds left out, so
    // only the one identification is given twice.
    const GEF_AT    = `/chargingStationOperators/${qa.chargingStationOperators.indexOf(gef)}`;
    const stationS1 = gef.chargingPools[0].chargingStations[0];
    const evseE11   = stationS1.EVSEs[0];
    if (gef.chargingPools[1]?.chargingStations?.[0]?.['@id'] !== 'DE*GEF*S3' || stationS1['@id'] !== 'DE*GEF*S1' || evseE11['@id'] !== 'DE*GEF*E1*1' ||
        gef.chargingPools[0].chargingStations[1]?.EVSEs?.[0]?.energyMeter?.['@id'] !== 'DE*GEF*M2*1' || evseE11.energyMeter?.['@id'] !== 'DE*GEF*M1*1')
        fail('QA.json: the stations, EVSEs and energy meters of DE*GEF are not where the vectors patch them');
    const stripped  = (entity, ...properties) => Object.fromEntries(Object.entries(entity).filter(([ key ]) => !properties.includes(key)));

    twice('version-twice-station-of-operator',   `${SPEC}, 2`,
          'DE*GEF has its charging station DE*GEF*S1 in DE*GEF*P1 and again in DE*GEF*P2, the second time without its EVSEs.',
          "The charging station 'DE*GEF*S1' of the operator 'DE*GEF' must not be given twice!",
          [ { op: 'add', path: `${GEF_AT}/chargingPools/1/chargingStations/0`, value: stripped(stationS1, 'EVSEs') } ]);

    twice('version-twice-evse-of-operator',      `${SPEC}, 2`,
          'DE*GEF has its EVSE DE*GEF*E1*1 in DE*GEF*S1 and again in DE*GEF*S2, the second time without its energy meter.',
          "The EVSE 'DE*GEF*E1*1' of the operator 'DE*GEF' must not be given twice!",
          [ { op: 'add', path: `${GEF_AT}/chargingPools/0/chargingStations/1/EVSEs/0`, value: stripped(evseE11, 'energyMeter') } ]);

    twice('version-twice-energy-meter-of-operator', `${SPEC}, 2`,
          'The EVSE DE*GEF*E2*1 of DE*GEF has the energy meter DE*GEF*M1*1, which its EVSE DE*GEF*E1*1 has.',
          "The energy meter 'DE*GEF*M1*1' of the operator 'DE*GEF' must not be given twice!",
          [ { op: 'replace', path: `${GEF_AT}/chargingPools/0/chargingStations/1/EVSEs/0/energyMeter/@id`, value: 'DE*GEF*M1*1' } ]);

    // Since a release is identified under its manufacturer and a certificate under its body (S36), only the same owner can
    // name one twice: GraphDefined its release, the PTB its certificate, the second time in another case - which its own
    // releases or certificates refuse, so that no two owners are ever compared (DuplicateTransparencySoftware and
    // DuplicateConformityCertificate of WWCP_POI3 no longer refuse a version first).
    twice('version-twice-release',               'libs/WWCP_POI/docs/TransparencySoftwareManufacturer.md',
          'GraphDefined has its release a second time, its identification in uppercase: refused by the releases of the manufacturer, before those of the roaming network.',
          "The transparency software release 'GRAPHDEFINED:CHARGY-1.5.0' of the transparency software manufacturer 'GraphDefined' must not be given twice!",
          [ { op: 'add', path: `${TSM_GD}/transparencySoftware/-`, value: { ...release, '@id': 'GRAPHDEFINED:CHARGY-1.5.0' } } ]);

    twice('version-twice-certificate',           'libs/WWCP_POI/docs/ConformityAssessmentBody.md',
          'The PTB has its certificate PTB:2026-0042 a second time, its identification in lowercase: refused by the certificates of the body, before those of the roaming network.',
          "The certificate 'ptb:2026-0042' of the conformity assessment body 'PTB' must not be given twice!",
          [ { op: 'add', path: `${CAB_PTB}/certificates/-`, value: ptb0042of('ptb:2026-0042') } ]);


    // ---- Versions: a release identified under its manufacturer, a certificate under the body issuing it - its owner's
    //      identification, a colon and a name of its own without one, the prefix compared without case (S36). A version
    //      holding one identified otherwise is refused, before any duplicate: what another owner gives the identification
    //      of one too.
    const S36       = `${SPEC}, 4.1, How releases and certificates are identified`;
    const notUnder  = (kind, id, owner) => kind === 'release'
                          ? `The transparency software release '${id}' of the manufacturer '${owner}' is not identified as one of it: by '${owner}:' and a name without a colon!`
                          : `The certificate '${id}' of the conformity assessment body '${owner}' is not identified as one of it: by '${owner}:' and a name without a colon!`;
    const ofOCC     = (releases) => [ { op: 'add', path: '/transparencySoftwareManufacturers/-', value: { '@id': 'OpenChargingCloud', name: { en: 'Open Charging Cloud' }, transparencySoftware: releases, created, lastChange: created } } ];
    const ofVDE     = (certificates) => [ { op: 'add', path: '/conformityAssessmentBodies/-', value: { '@id': 'VDE', name: { de: 'VDE Prüf- und Zertifizierungsinstitut' }, notifiedFor: [ 'MID' ], certificates, created, lastChange: created } } ];

    twice('version-release-not-under-its-manufacturer', S36,
          'OpenChargingCloud has a release identified without its manufacturer: CHARGY-1.5.0, the identification of the release of GraphDefined before S36, in uppercase.',
          notUnder('release', 'CHARGY-1.5.0', 'OpenChargingCloud'), ofOCC([ { ...release, '@id': 'CHARGY-1.5.0' } ]));
    twice('version-release-under-another-manufacturer', S36,
          'OpenChargingCloud has a release of the identification of the one of GraphDefined, in uppercase: under another manufacturer.',
          notUnder('release', 'GRAPHDEFINED:CHARGY-1.5.0', 'OpenChargingCloud'), ofOCC([ { ...release, '@id': 'GRAPHDEFINED:CHARGY-1.5.0' } ]));
    twice('version-release-name-with-a-colon',   S36,
          'GraphDefined has a second release whose name has a colon: GraphDefined:chargy:2.0.',
          notUnder('release', 'GraphDefined:chargy:2.0', 'GraphDefined'),
          [ { op: 'add', path: `${TSM_GD}/transparencySoftware/-`, value: { ...release, '@id': 'GraphDefined:chargy:2.0', version: '2.0' } } ]);
    twice('version-release-without-a-name',      S36,
          'GraphDefined has a second release of its identification and a colon alone: GraphDefined:.',
          notUnder('release', 'GraphDefined:', 'GraphDefined'),
          [ { op: 'add', path: `${TSM_GD}/transparencySoftware/-`, value: { ...release, '@id': 'GraphDefined:', version: '2.0' } } ]);
    twice('version-certificate-not-under-its-body', S36,
          'The VDE has a certificate identified without its body: ptb-2026-0042, the identification of the certificate of the PTB before S36, in lowercase.',
          notUnder('certificate', 'ptb-2026-0042', 'VDE'), ofVDE([ ptb0042of('ptb-2026-0042') ]));
    twice('version-certificate-under-another-body', S36,
          'The VDE has a certificate of the identification of the one of the PTB, in lowercase: under another body.',
          notUnder('certificate', 'ptb:2026-0042', 'VDE'), ofVDE([ ptb0042of('ptb:2026-0042') ]));

    // ---- Identifications compared without case beyond ASCII: character by character by its simple upper case, a
    //      character outside of ASCII never one of ASCII - as StringComparison.OrdinalIgnoreCase compares them, and so
    //      WWCP_POI3 its ConformityAssessmentBody_Id (WWCP_POI2), its certificates under their body (S36). Ä and ä are
    //      one, ᾳ and ᾼ (its simple upper case, not ΑΙ, its full one) as well; ı and I, ſ and S are not (D40, fixed).
    {
        const CASE      = `${SPEC}, 2, Identifications; WWCP_POI2 ConformityAssessmentBody_Id`;
        const ofNetwork = (error) => `The given JSON representation of a roaming network is invalid: ${error}`;
        const lab       = (id) => ({ '@id': id, name: { en: 'Calibration laboratory' }, created, lastChange: created });
        const iPTB      = qa.conformityAssessmentBodies.findIndex(body => body['@id'] === 'PTB');
        if (qa.conformityAssessmentBodies.map(body => body['@id']).join() !== 'BSI,PTB')
            fail('QA.json: its conformity assessment bodies are no longer BSI and PTB');
        const twoLabs   = (first, second) => [ { op: 'add', path: `/conformityAssessmentBodies/${iPTB}`, value: lab(second) },
                                               { op: 'add', path: `/conformityAssessmentBodies/${iPTB}`, value: lab(first) } ];
        const bodyOf    = (id, certificateId) => [ { op: 'add', path: '/conformityAssessmentBodies/-', value: { '@id': id, name: { en: id }, notifiedFor: [ 'MID' ], certificates: [ ptb0042of(certificateId) ], created, lastChange: created } } ];

        twice('version-twice-body-umlaut',          CASE,
              'Two conformity assessment bodies LAB-Ä and LAB-ä: one identification, Ä the simple upper case of ä.',
              ofNetwork("The conformity assessment body 'LAB-ä' must not be given twice!"), twoLabs('LAB-Ä', 'LAB-ä'));
        twice('version-twice-body-deseret',         CASE,
              'Two conformity assessment bodies LAB-𐐀 and LAB-𐐨 (Deseret U+10400 and U+10428, each a surrogate pair): one identification, compared character by character, not UTF-16 code unit by code unit.',
              ofNetwork("The conformity assessment body 'LAB-𐐨' must not be given twice!"), twoLabs('LAB-𐐀', 'LAB-𐐨'));
        refuse({ id: 'version-twice-body-ypogegrammeni', kind: 'version', basis: CASE,
                 description: 'Two conformity assessment bodies LAB-ᾳ and LAB-ᾼ: one identification, ᾼ the simple upper case of ᾳ (its full one, ΑΙ, is two characters).',
                 reason: ofNetwork("The conformity assessment body 'LAB-ᾼ' must not be given twice!"),
                 document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...twoLabs('LAB-ᾳ', 'LAB-ᾼ') ]) });
        refuse({ id: 'version-certificate-dotless-i-not-under-its-body', kind: 'version', basis: `${CASE}; ${S36}`,
                 description: 'The VDI has a certificate VDı:2026-0042: its prefix, of a dotless ı, is not the VDI - ı, outside of ASCII, is not compared as I.',
                 reason: notUnder('certificate', 'VDı:2026-0042', 'VDI'),
                 document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...bodyOf('VDI', 'VDı:2026-0042') ]) });
        refuse({ id: 'version-certificate-long-s-not-under-its-body', kind: 'version', basis: `${CASE}; ${S36}`,
                 description: 'The SGS has a certificate ſGS:2026-0042: its prefix, of a long ſ, is not the SGS - ſ, outside of ASCII, is not compared as S.',
                 reason: notUnder('certificate', 'ſGS:2026-0042', 'SGS'),
                 document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...bodyOf('SGS', 'ſGS:2026-0042') ]) });
    }

    // ---- Versions: hardware revisions, firmware versions and serial numbers taken as given, not trimmed, not empty and
    //      neither beginning nor ending with whitespace as Char.IsWhiteSpace tells it (HardwareRevision, FirmwareVersion
    //      and SerialNumber of WWCP_POI2), and those of a model or of a certificate each once (ModelVersions.Of). The head
    //      of the run with one of them changed, without its eTags, as above; the refusal names it (`reason`) in the words
    //      both share: WWCP_POI names the text it refuses, not what names it.
    const DOCS      = 'libs/WWCP_POI/docs';
    const named     = (pointer, id) => at(qa, `${pointer}/@id`) === id ? pointer : fail(`QA.json#${pointer} is not ${id}`);
    const station   = named('/chargingStationOperators/0/chargingPools/0/chargingStations/0', 'DE*GEF*S1');
    const meter     = named(`${station}/EVSEs/0/energyMeter`,                                'DE*GEF*M1*1');
    const acStation = named('/chargingStationOperators/0/chargingStationTemplates/0',        'DE*GEF*ST_AC');
    const dcMeter   = named('/chargingStationOperators/0/energyMeterTemplates/1',            'DE*GEF*EMT_DC');
    const dc300     = named('/chargingStationManufacturers/0/chargingStationModels/1',       'GD-DC300');
    const kdm500    = named('/energyMeterManufacturers/0/energyMeterModels/0',               'KDM-500');
    const ptb0017   = named(`${CAB_PTB}/certificates/0`,                  'PTB:2026-0017');
    const ptb0042   = named(`${CAB_PTB}/certificates/1`,                  'PTB:2026-0042');
    const withText  = twice;

    // ---- Versions: who states a certificate (4.1) - its body, naming no statedBy, or the roaming network operator in
    //      its place, which says so; nobody else, and nothing but that text (WWCP_POI.TS 2baa94b reads it so, too).
    twice('version-certificate-stated-by-another', `${SPEC}, 4.1, Who states a certificate`,
          'The certificate PTB:2026-0042 of the PTB names the BSI in its statedBy: a certificate is stated by its body, which names no statedBy, or by the roaming network operator in its place.',
          "The certificate 'PTB:2026-0042' is stated by its conformity assessment body, or by the roaming network operator in its place, 'roamingNetworkOperator', not by 'BSI'!",
          [ { op: 'add', path: `${CAB_PTB}/certificates/1/statedBy`, value: 'BSI' } ]);
    twice('version-certificate-stated-by-in-another-case', `${SPEC}, 4.1, Who states a certificate`,
          'The certificate PTB:2026-0042 names the roaming network operator in its statedBy as RoamingNetworkOperator: the text is compared as it is written.',
          "The certificate 'PTB:2026-0042' is stated by its conformity assessment body, or by the roaming network operator in its place, 'roamingNetworkOperator', not by 'RoamingNetworkOperator'!",
          [ { op: 'add', path: `${CAB_PTB}/certificates/1/statedBy`, value: 'RoamingNetworkOperator' } ]);
    twice('version-certificate-stated-by-no-text', `${SPEC}, 4.1, Who states a certificate`,
          'The certificate PTB:2026-0042 names a number in its statedBy.',
          'statedBy: expected a string.',
          [ { op: 'add', path: `${CAB_PTB}/certificates/1/statedBy`, value: 5 } ]);

    quoted(`${DOCS}/ChargingStation.md`,             'taken as given, not trimmed and compared ordinally, case included; not empty and neither beginning nor ending with whitespace.', 'that a serial number is taken as given');
    quoted(`${DOCS}/EnergyMeter.md`,                 'taken as given, not trimmed and compared ordinally, case included; not empty and neither beginning nor ending with whitespace.', 'that a serial number is taken as given');
    quoted(`${DOCS}/ChargingStationManufacturer.md`, 'The hardware revisions it was built in, each once, none empty or beginning or ending with whitespace, in their given order.',      'that a model names its hardware revisions each once, as given');
    quoted(`${DOCS}/EnergyMeterManufacturer.md`,     'The hardware revisions it was built in, each once, none empty or beginning or ending with whitespace, in their given order.',      'that a model names its hardware revisions each once, as given');
    quoted(`${DOCS}/ConformityAssessmentBody.md`,    'each one of the `hardwareRevisions` of the model, compared ordinally; each once, in their given order.',                          'that a certificate names the hardware revisions of its model each once');

    withText('version-text-station-serial-number',          `${DOCS}/ChargingStation.md`,
             'The charging station DE*GEF*S1 names a serial number ending with a tab: a serial number is taken as given, not trimmed, and neither begins nor ends with whitespace.',
             "Invalid serial number 'DCS-2026-001\t'!",
             [ { op: 'add', path: `${station}/serialNumber`, value: 'DCS-2026-001\t' } ]);

    withText('version-text-meter-serial-number',            `${DOCS}/EnergyMeter.md`,
             'The energy meter DE*GEF*M1*1 names its serial number with a space before it.',
             "Invalid serial number ' DCM-2026-001-1'!",
             [ { op: 'replace', path: `${meter}/serialNumber`, value: ' DCM-2026-001-1' } ]);

    withText('version-text-template-hardware-revision',     `${DOCS}/ChargingStationTemplate.md, ${DOCS}/ChargingStationManufacturer.md`,
             'The charging station template DE*GEF*ST_AC names an empty hardware revision: it gives one of the hardware revisions of its model, none of which is empty.',
             "Invalid hardware revision ''!",
             [ { op: 'replace', path: `${acStation}/hardwareRevision`, value: '' } ]);

    withText('version-text-template-firmware-version',      `${DOCS}/EnergyMeterTemplate.md, ${DOCS}/EnergyMeterManufacturer.md`,
             'The energy meter template DE*GEF*EMT_DC names its firmware version followed by U+0085 (NEL): whitespace as Char.IsWhiteSpace tells it, though String.prototype.trim keeps it.',
             "Invalid firmware version '3.2\u0085'!",
             [ { op: 'replace', path: `${dcMeter}/firmwareVersion`, value: '3.2\u0085' } ]);

    withText('version-text-model-hardware-revision',        `${DOCS}/EnergyMeterManufacturer.md`,
             'The energy meter model KDM-500 names a further hardware revision ending with a space.',
             "Invalid hardware revision '2.2 '!",
             [ { op: 'add', path: `${kdm500}/hardwareRevisions/-`, value: '2.2 ' } ]);

    withText('version-text-model-twice',                    `${DOCS}/ChargingStationManufacturer.md`,
             'The charging station model GD-DC300 names the firmware version 2.4.0 twice.',
             "A firmware version of the charging station model 'GD-DC300' must not be given twice!",
             [ { op: 'add', path: `${dc300}/firmwareVersions/-`, value: '2.4.0' } ]);

    withText('version-text-certificate-hardware-revision',  `${DOCS}/ConformityAssessmentBody.md, ${DOCS}/EnergyMeterManufacturer.md`,
             'The certificate PTB:2026-0017 names a further hardware revision with a space before it: it names hardware revisions of its model, none of which begins with whitespace.',
             "hardwareRevisions[1]: Invalid text representation of a hardware revision: ' 2.1'!",
             [ { op: 'add', path: `${ptb0017}/hardwareRevisions/-`, value: ' 2.1' } ]);

    withText('version-text-certificate-energy-meter',       `${DOCS}/ConformityAssessmentBody.md, ${DOCS}/EnergyMeterManufacturer.md`,
             'The energy meter the certificate PTB:2026-0042 was issued with names its firmware version followed by a no-break space (U+00A0).',
             "energyMeters[0]: firmwareVersions[0]: Invalid text representation of a firmware version: '3.2 '!",
             [ { op: 'replace', path: `${ptb0042}/energyMeters/0/firmwareVersions/0`, value: '3.2 ' } ]);

    withText('version-text-certificate-twice',              `${DOCS}/ConformityAssessmentBody.md`,
             'The certificate PTB:2026-0017 names the hardware revision 2.1 twice.',
             "A hardware revision of the certificate 'PTB:2026-0017' must not be given twice!",
             [ { op: 'add', path: `${ptb0017}/hardwareRevisions/-`, value: '2.1' } ]);

    withText('version-text-certificate-energy-meter-twice', `${DOCS}/ConformityAssessmentBody.md`,
             'The energy meter the certificate PTB:2026-0042 was issued with names the hardware revision 2.1 twice.',
             "A hardware revision of the certified energy meter model 'KDM-500' of 'KERNBERG' must not be given twice!",
             [ { op: 'add', path: `${ptb0042}/energyMeters/0/hardwareRevisions/-`, value: '2.1' } ]);

    // ---- Versions: a certificate as WWCP_POI takes it (ConformityCertificate and CertifiedEnergyMeter of WWCP_POI2): for
    //      exactly one model, with its manufacturer; at least one hardware revision and one firmware version, also of each
    //      energy meter it was issued with; an absolute documentURL, a legislation not empty, notBefore not after
    //      notAfter; at least one release, none twice, none both verified and compatible (compared without case, as
    //      releases are); energy meters of a charging station model only, each model once (without case, as models are).
    //      The head of the run with one certificate changed, without its eTags, as above; the refusal names it (`reason`)
    //      in the words of WWCP_POI. PTB:2026-0017 is for the energy meter model KDM-500, PTB:2026-0042 for the charging
    //      station model GD-DC300, issued with KDM-500.
    const CERTIFICATES = `${DOCS}/ConformityAssessmentBody.md`;
    const malformed    = (id, description, reason, patch) =>
                             refuse({ id, kind: 'version', basis: CERTIFICATES, description, reason,
                                      document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...patch ]) });

    quoted(CERTIFICATES, '- For exactly one model: `chargingStationManufacturerId` and `chargingStationModel`, or `energyMeterManufacturerId` and\n  `energyMeterModel`, each with its manufacturer.',
           'that a certificate is for exactly one model, with its manufacturer');
    quoted(CERTIFICATES, 'Mandatory, at least one: the hardware revisions of the model it covers',                                   'that a certificate names at least one hardware revision');
    quoted(CERTIFICATES, 'Mandatory, at least one: the firmware versions of the model it covers',                                     'that a certificate names at least one firmware version');
    quoted(CERTIFICATES, '| `documentURL` | URL | update/remove | Absolute;',                                                         'that the documentURL of a certificate is absolute');
    quoted(CERTIFICATES, '| `legislation` | string | update/remove | The legislation it is issued under, e.g. `MID`: one its body is `notifiedFor`. |',
           'what legislation a certificate names');
    quoted(CERTIFICATES, '| `notAfter` | timestamp | update/remove | End of validity; not before `notBefore`. |',                    'that a certificate ends no earlier than it begins');
    quoted(CERTIFICATES, '- At least one release in both lists together; a release not in both, not twice, not empty.',              'which releases a certificate names');
    quoted(CERTIFICATES, 'a model of an energy meter manufacturer of the network in at least one of its hardware revisions and firmware versions; each model once, in their given order; omitted when none. A certificate for an energy meter model names none.',
           'which energy meters a certificate names');

    malformed('version-certificate-model-none',
              'The certificate PTB:2026-0017 names no model: its energyMeterManufacturerId and energyMeterModel removed.',
              "The certificate 'PTB:2026-0017' must be for either a charging station model or an energy meter model!",
              [ { op: 'remove', path: `${ptb0017}/energyMeterManufacturerId` }, { op: 'remove', path: `${ptb0017}/energyMeterModel` } ]);

    malformed('version-certificate-model-both',
              'The certificate PTB:2026-0017 for the energy meter model KDM-500 of KERNBERG names the charging station model GD-DC300 of GraphDefined as well.',
              "The certificate 'PTB:2026-0017' must be for either a charging station model or an energy meter model!",
              [ { op: 'add', path: `${ptb0017}/chargingStationManufacturerId`, value: 'GraphDefined' }, { op: 'add', path: `${ptb0017}/chargingStationModel`, value: 'GD-DC300' } ]);

    malformed('version-certificate-model-without-manufacturer',
              'The certificate PTB:2026-0042 names the charging station model GD-DC300 without its manufacturer.',
              "The certificate 'PTB:2026-0042' must name the charging station model it is for with its manufacturer!",
              [ { op: 'remove', path: `${ptb0042}/chargingStationManufacturerId` } ]);

    malformed('version-certificate-manufacturer-without-model',
              'The certificate PTB:2026-0017 names the energy meter manufacturer KERNBERG without its model.',
              "The certificate 'PTB:2026-0017' must name the energy meter model it is for with its manufacturer!",
              [ { op: 'remove', path: `${ptb0017}/energyMeterModel` } ]);

    malformed('version-certificate-hardware-revisions-none',
              'The certificate PTB:2026-0017 names no hardware revision: an empty array.',
              "The certificate 'PTB:2026-0017' must name at least one hardware revision of its model!",
              [ { op: 'replace', path: `${ptb0017}/hardwareRevisions`, value: [] } ]);

    malformed('version-certificate-firmware-versions-none',
              'The certificate PTB:2026-0042 names no firmware version: none given.',
              "The certificate 'PTB:2026-0042' must name at least one firmware version of its model!",
              [ { op: 'remove', path: `${ptb0042}/firmwareVersions` } ]);

    // Without a slash before it: .NET on Linux takes "/certificates/…" as an absolute URI, of a file.
    malformed('version-certificate-document-url-relative',
              'The certificate PTB:2026-0017 names its documentURL as a relative reference, a path without scheme and host.',
              'documentURL: expected an absolute URL.',
              [ { op: 'replace', path: `${ptb0017}/documentURL`, value: 'certificates/PTB-2026-0017.pdf' } ]);

    malformed('version-certificate-legislation-empty',
              'The certificate PTB:2026-0042 names a legislation of a space alone.',
              'A legislation must not be empty.',
              [ { op: 'replace', path: `${ptb0042}/legislation`, value: ' ' } ]);

    malformed('version-certificate-validity-reversed',
              'The certificate PTB:2026-0017 ends a millisecond before it begins: its notAfter before its notBefore.',
              'notBefore must not exceed notAfter.',
              [ { op: 'replace', path: `${ptb0017}/notAfter`, value: new Date(Date.parse(at(qa, `${ptb0017}/notBefore`)) - 1).toISOString() } ]);

    malformed('version-certificate-release-none',
              'The certificate PTB:2026-0017 names no transparency software release, neither verified nor compatible.',
              'A document must identify at least one software release.',
              [ { op: 'replace', path: `${ptb0017}/verifiedTransparencySoftwareIds`, value: [] } ]);

    malformed('version-certificate-release-twice',
              'The certificate PTB:2026-0042 names its verified release GraphDefined:chargy-1.5.0 twice.',
              'Empty or duplicate TransparencySoftware reference.',
              [ { op: 'add', path: `${ptb0042}/verifiedTransparencySoftwareIds/-`, value: 'GraphDefined:chargy-1.5.0' } ]);

    malformed('version-certificate-release-both',
              'The certificate PTB:2026-0042 names its verified release GraphDefined:chargy-1.5.0 as compatible as well, in uppercase: releases are compared without case.',
              'A release cannot be both verified and merely compatible in the same document.',
              [ { op: 'add', path: `${ptb0042}/compatibleTransparencySoftwareIds/-`, value: 'GRAPHDEFINED:CHARGY-1.5.0' } ]);

    malformed('version-certificate-energy-meters-of-meter-model',
              'The certificate PTB:2026-0017 for the energy meter model KDM-500 names that model as an energy meter it was issued with: only a certificate of a charging station model names energy meters.',
              "The certificate 'PTB:2026-0017' of an energy meter model names no energy meters!",
              [ { op: 'add', path: `${ptb0017}/energyMeters`, value: [ { manufacturerId: 'KERNBERG', modelId: 'KDM-500', hardwareRevisions: [ '2.1' ], firmwareVersions: [ '3.2' ] } ] } ]);

    malformed('version-certificate-energy-meter-twice',
              'The certificate PTB:2026-0042 names the energy meter model KDM-500 of KERNBERG twice, the second time in lowercase: models are compared without case.',
              "The energy meter model 'KDM-500' of 'KERNBERG' must not be given twice in the certificate 'PTB:2026-0042'!",
              [ { op: 'add', path: `${ptb0042}/energyMeters/-`, value: { manufacturerId: 'KERNBERG', modelId: 'kdm-500', hardwareRevisions: [ '2.1' ], firmwareVersions: [ '3.2' ] } } ]);

    malformed('version-certificate-energy-meter-hardware-revisions-none',
              'The energy meter the certificate PTB:2026-0042 was issued with names no hardware revision: an empty array.',
              "The certified energy meter model 'KDM-500' of 'KERNBERG' must name at least one hardware revision!",
              [ { op: 'replace', path: `${ptb0042}/energyMeters/0/hardwareRevisions`, value: [] } ]);

    malformed('version-certificate-energy-meter-firmware-versions-none',
              'The energy meter the certificate PTB:2026-0042 was issued with names no firmware version: none given.',
              "The certified energy meter model 'KDM-500' of 'KERNBERG' must name at least one firmware version!",
              [ { op: 'remove', path: `${ptb0042}/energyMeters/0/firmwareVersions` } ]);

    // ---- Versions: a conformity assessment body as WWCP_POI takes it (ConformityAssessmentBody of WWCP_POI3): its
    //      notifiedBodyNumber four digits, the legislations it is notifiedFor none empty and each once, every certificate
    //      it issued under a legislation one it is notified for. The head of the run with PTB changed, which is notified
    //      for MID as 0102, without its eTags, as above (D14, fixed in WWCP_POI.TS 4ff1fc2).
    const ptbAt = named(CAB_PTB, 'PTB');
    const bodyMalformed = (id, description, reason, patch) =>
                              refuse({ id, kind: 'version', basis: CERTIFICATES, description, reason,
                                       document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, ...patch ]) });
    if (JSON.stringify(at(qa, `${ptbAt}/notifiedFor`)) !== '["MID"]' || at(qa, `${ptbAt}/notifiedBodyNumber`) !== '0102' || at(qa, `${ptb0042}/legislation`) !== 'MID')
        fail('QA.json: PTB is no longer notified for MID alone as 0102, or PTB:2026-0042 not issued under MID');

    quoted(CERTIFICATES, 'Its number as a notified body: four digits, e.g. `0102`',                     'that a notified body number is four digits');
    quoted(CERTIFICATES, 'The legislations it is a notified body for, each once',                           'that a body is notified for each legislation once');
    quoted(CERTIFICATES, '`MID` and `CRA` (`ConformityAssessmentBody.Legislations`) are well known, any other nonempty text names another one.',
           'that a legislation is a nonempty text');

    bodyMalformed('version-body-certificate-not-notified',
              'The certificate PTB:2026-0042 is issued under the legislation CRA, for which its body, notified for MID, is no notified body.',
              "The certificate 'PTB:2026-0042' is issued under the legislation 'CRA', which the conformity assessment body 'PTB' is not notified for!",
              [ { op: 'replace', path: `${ptb0042}/legislation`, value: 'CRA' } ]);

    bodyMalformed('version-body-number-three-digits',
              'PTB names its notified body number in three digits, 102 for 0102.',
              "The notified body number '102' of the conformity assessment body 'PTB' must be four digits!",
              [ { op: 'replace', path: `${ptbAt}/notifiedBodyNumber`, value: '102' } ]);

    bodyMalformed('version-body-notified-for-empty',
              'PTB is notified for MID and for an empty legislation.',
              "A legislation the conformity assessment body 'PTB' is notified for must not be empty!",
              [ { op: 'replace', path: `${ptbAt}/notifiedFor`, value: [ '', 'MID' ] } ]);

    bodyMalformed('version-body-notified-for-twice',
              'PTB is notified for MID twice.',
              "A legislation the conformity assessment body 'PTB' is notified for must not be given twice!",
              [ { op: 'replace', path: `${ptbAt}/notifiedFor`, value: [ 'MID', 'MID' ] } ]);

    // Its legislations as the content holds them, in their ordinal order (SPECIFICATION.md 2, Written forms; WWCP_POI
    // 8108522, WWCP_POI.TS 9decdb5); its number and its legislations texts; its number one no other body has (S32).
    const bsiAt = named('/conformityAssessmentBodies/0', 'BSI');
    if ('notifiedBodyNumber' in at(qa, bsiAt))
        fail('QA.json: BSI names a notified body number already');
    quoted(SPEC,         'and the `notifiedFor`\n  of a conformity assessment body out of its ordinal order, and the `accreditations` of a calibration laboratory\n  written otherwise (4.1), are refused', 'that a reader refuses a notifiedFor out of its ordinal order');
    quoted(SPEC,         '`measurands`, `notifiedFor`, `cardTypes`',                                    'that the content holds the legislations of a body in their ordinal order');
    quoted(CERTIFICATES, '- Two bodies can not have the same `notifiedBodyNumber`.',                     'that a notified body number names one body');

    bodyMalformed('version-body-notified-for-out-of-order',
              'PTB is notified for MID and CRA, in this order: not the ordinal one, in which the content holds them and WWCP_POI would write them again.',
              "The legislations the conformity assessment body 'PTB' is notified for are written in their ordinal order!",
              [ { op: 'replace', path: `${ptbAt}/notifiedFor`, value: [ 'MID', 'CRA' ] } ]);

    bodyMalformed('version-body-number-not-a-text',
              'PTB names its notified body number as the number 102.',
              'The notified body number must be a text!',
              [ { op: 'replace', path: `${ptbAt}/notifiedBodyNumber`, value: 102 } ]);

    bodyMalformed('version-body-notified-for-not-texts',
              'PTB names the legislation it is notified for as a text, not in an array.',
              'The legislations notified for must be a JSON array of texts!',
              [ { op: 'replace', path: `${ptbAt}/notifiedFor`, value: 'MID' } ]);

    bodyMalformed('version-body-number-twice',
              'BSI names the notified body number of PTB, 0102, as its own: the number of PTB, which follows BSI, is the one of BSI already.',
              "The notified body number '0102' of the conformity assessment body 'PTB' is the one of the conformity assessment body 'BSI' already!",
              [ { op: 'add', path: `${bsiAt}/notifiedBodyNumber`, value: '0102' } ]);

    // ---- Versions: EV Taler (concepts/EVTaler.md, phase 1): the merchant of a charging station operator at a GNU Taler
    //      merchant backend (EVTalerMerchant and EVTalerExchange of WWCP_POI3) - base URLs HTTPS, without user, query
    //      and fragment, ending in '/'; public keys as GNU Taler writes them; at least one exchange, each once, with an
    //      ISO 4217 currency but XXX and its name -, a charging pool naming the payment option EVTaler only with it, and
    //      signing keys of the usages POI knows, payments among them. The head of the run, which names no merchant, with
    //      the merchant of the example of ChargingStationOperator.md given, one of its values changed, or with a pool or
    //      a key changed, without its eTags, as above; the refusal names it (`reason`) in the words of WWCP_POI3.
    const OPERATOR    = EV_TALER_DOC;
    const POOL        = `${DOCS}/ChargingPool.md`;
    const gefAt       = named('/chargingStationOperators/0', 'DE*GEF');
    const pool1       = named(`${gefAt}/chargingPools/0`,  'DE*GEF*P1');
    const evTaler     = evTalerOfTheExample();
    const exchange    = evTaler.exchanges?.[0] ?? fail(`${OPERATOR}: the example of an EV Taler merchant names no exchange`);
    const CROCKFORD   = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    const lastBitsOf  = (key) => CROCKFORD.indexOf(key.at(-1)) & 0x0F;
    const merchant    = (changed) => [ { op: 'add', path: `${gefAt}/evTaler`, value: { ...evTaler, ...changed } } ];
    const withMerchant = twice;

    if (lastBitsOf(evTaler.merchantPublicKey) !== 0 || evTaler.merchantPublicKey.length !== 52)
        fail(`${OPERATOR}: the merchant public key of the example is no key as GNU Taler writes it`);
    if ('evTaler' in at(qa, gefAt) || 'paymentOptions' in at(qa, pool1))
        fail('QA.json: DE*GEF names an EV Taler merchant, or DE*GEF*P1 payment options, already');

    quoted(OPERATOR, 'The base URL of its instance at the merchant backend: HTTPS, without user, query and fragment, ending in `/`', 'what the merchant base URL is');
    quoted(OPERATOR, "52 characters of Crockford's Base32 in upper case, the last 4 bits zero",                                   'how a public key of GNU Taler is written');
    quoted(OPERATOR, '1..n exchanges it accepts, in the ordinal order of their `masterPublicKey`, each once.',                    'that a merchant accepts at least one exchange, each once');
    quoted(OPERATOR, '| `baseURL` | URL | Its base URL, as `merchantBaseURL`. |',                                                 'that the base URL of an exchange is one as the merchant base URL');
    quoted(OPERATOR, 'The ISO 4217 code of its coins, as the `currency` of a charging tariff; `XXX` is refused.',                 'which currency an exchange names');
    quoted(OPERATOR, 'Its name as drivers see it, mandatory',                                                                       'that an exchange names its name');
    quoted(OPERATOR, 'a charging pool or charging pool template of the operator naming `EVTaler` needs `evTaler`',                'that a pool naming EVTaler needs the merchant');
    quoted(POOL,     'a pool\nnaming it needs the `evTaler` merchant of its [operator]',                                            'that a pool naming EVTaler needs the merchant');
    quoted(OPERATOR, '`payments` (its `evTaler` merchant, the `webPaymentURL` of it, its pools, stations and their templates, and its settlement statements of EV Taler sessions) and `party` (its other own properties, rotating its signing keys); everything without. In their ordinal order; unknown ones are refused.',
           'that the usages of a signing key are those POI knows');

    withMerchant('version-evtaler-pool-without-merchant', `${POOL}, ${OPERATOR}`,
                 'The charging pool DE*GEF*P1 names the payment option EVTaler, its operator DE*GEF no EV Taler merchant.',
                 "The charging pool 'DE*GEF*P1' names the payment option 'EVTaler', but its operator 'DE*GEF' has no EV Taler merchant!",
                 [ { op: 'add', path: `${pool1}/paymentOptions`, value: [ 'EVTaler' ] } ]);

    const merchantURL = (id, description, url, reason) =>
        withMerchant(id, OPERATOR, `DE*GEF names the EV Taler merchant of the example, its merchant base URL ${description}.`,
                     `The merchant base URL '${url}' must ${reason}`, merchant({ merchantBaseURL: url }));

    merchantURL('version-evtaler-merchant-url-http',     'with http instead of https', evTaler.merchantBaseURL.replace('https://', 'http://'),                    'be an HTTPS URL!');
    merchantURL('version-evtaler-merchant-url-user',     'naming a user',              evTaler.merchantBaseURL.replace('https://', 'https://gef@'),               'not name a user!');
    merchantURL('version-evtaler-merchant-url-query',    'with a query',               `${evTaler.merchantBaseURL}?instance=de-gef`,                               'have neither a query nor a fragment!');
    merchantURL('version-evtaler-merchant-url-no-slash', "not ending in '/'",          evTaler.merchantBaseURL.replace(/\/$/, ''),                                "end with '/'!");

    // The authentication mode SecureDynamicQRCode (WWCP_POI `76d3653`, decision D8): its channels, at least one, of BLE,
    // Display and NFC, each once; no other type names channels.
    const POOL_DOC  = 'libs/WWCP_POI/docs/ChargingPool.md';
    quoted(POOL_DOC, '| `channels` | array of texts | Mandatory for `SecureDynamicQRCode`, refused for other types: how its stations give the URL of the code, `BLE`, `Display`, `NFC`; ordinal order, each once. |',
           'what the channels of a secure dynamic QR code are');
    const qrModes   = (modes) => [ { op: 'add', path: `${pool1}/authenticationModes`, value: modes } ];
    const qrRefused = (id, description, reason, modes) =>
        withMerchant(id, POOL_DOC, `The charging pool DE*GEF*P1 names ${description}.`, reason, qrModes(modes));
    qrRefused('version-qr-code-without-channels', 'the authentication mode SecureDynamicQRCode without its channels',
              "The authentication mode 'SecureDynamicQRCode' needs the channels its URL is given over: BLE, Display, NFC!", [ { type: 'SecureDynamicQRCode' } ]);
    qrRefused('version-qr-code-channels-none', 'the authentication mode SecureDynamicQRCode with no channel, an empty array',
              "The authentication mode 'SecureDynamicQRCode' needs the channels its URL is given over: BLE, Display, NFC!", [ { type: 'SecureDynamicQRCode', channels: [] } ]);
    qrRefused('version-qr-code-channel-unknown', 'the authentication mode SecureDynamicQRCode given over the channel QR, which is none of BLE, Display and NFC',
              "Invalid channel of the secure dynamic QR code 'QR'!", [ { type: 'SecureDynamicQRCode', channels: [ 'QR' ] } ]);
    qrRefused('version-qr-code-channel-twice', 'the authentication mode SecureDynamicQRCode given over its display twice',
              'A channel of the secure dynamic QR code must not be given twice!', [ { type: 'SecureDynamicQRCode', channels: [ 'Display', 'Display' ] } ]);
    qrRefused('version-qr-code-channels-of-rfid', 'the authentication mode RFID with a channel, which only SecureDynamicQRCode names',
              "Only SecureDynamicQRCode names channels, not 'RFID'!", [ { type: 'RFID', channels: [ 'Display' ] } ]);

    // Where drivers ask for offers (EV Taler, phase 3; WWCP_POI `62390ca`, WWCP_POI.TS `a7e8775`): optional, a base URL
    // as the merchant base URL.
    quoted(OPERATOR, '| `offersURL` | URL | Optional: where drivers ask for offers, the POI_API base of the roaming network at the server that makes them for the operator, e.g. `https://poi.gef.example/RNs/QA/`; HTTPS, as `merchantBaseURL`.',
           'what the offers URL is');
    const OFFERS_URL = 'https://poi.gef.example/RNs/QA/';
    const offersURL  = (id, description, url, reason) =>
        withMerchant(id, OPERATOR, `DE*GEF names the EV Taler merchant of the example, where drivers ask for offers at ${url}, ${description}.`,
                     `The offers URL '${url}' must ${reason}`, merchant({ offersURL: url }));

    offersURL('version-evtaler-offers-url-http',     'with http instead of https', OFFERS_URL.replace('https://', 'http://'),      'be an HTTPS URL!');
    offersURL('version-evtaler-offers-url-user',     'naming a user',              OFFERS_URL.replace('https://', 'https://gef@'), 'not name a user!');
    offersURL('version-evtaler-offers-url-query',    'with a query',               `${OFFERS_URL}?evse=DE*GEF*E1*1`,               'have neither a query nor a fragment!');
    offersURL('version-evtaler-offers-url-no-slash', "not ending in '/'",          OFFERS_URL.replace(/\/$/, ''),                  "end with '/'!");

    withMerchant('version-evtaler-merchant-key-lowercase', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, its merchant public key in lower case: the same key, but not as GNU Taler writes it.',
                 `An EV Taler merchant needs its merchant public key, as GNU Taler writes it, not '${evTaler.merchantPublicKey.toLowerCase()}'!`,
                 merchant({ merchantPublicKey: evTaler.merchantPublicKey.toLowerCase() }));

    const lastBitsSet = evTaler.merchantPublicKey.slice(0, -1) + CROCKFORD[CROCKFORD.indexOf(evTaler.merchantPublicKey.at(-1)) + 1];
    withMerchant('version-evtaler-merchant-key-last-bits', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, the last character of its merchant public key the next one of the alphabet: 52 characters of 5 bits are 260, a key of 32 bytes 256, the last 4 bits are zero.',
                 `An EV Taler merchant needs its merchant public key, as GNU Taler writes it, not '${lastBitsSet}'!`,
                 merchant({ merchantPublicKey: lastBitsSet }));

    withMerchant('version-evtaler-exchanges-none', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example without an exchange: an empty array.',
                 'A merchant accepts at least one exchange!',
                 merchant({ exchanges: [] }));

    withMerchant('version-evtaler-exchange-twice', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, its exchange twice.',
                 'An exchange must not be given twice!',
                 merchant({ exchanges: [ exchange, exchange ] }));

    withMerchant('version-evtaler-exchange-url-http', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, the base URL of its exchange with http instead of https.',
                 `The base URL of the exchange '${exchange.masterPublicKey}' '${exchange.baseURL.replace('https://', 'http://')}' must be an HTTPS URL!`,
                 merchant({ exchanges: [ { ...exchange, baseURL: exchange.baseURL.replace('https://', 'http://') } ] }));

    withMerchant('version-evtaler-exchange-key-lowercase', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, the master public key of its exchange in lower case.',
                 `An exchange needs its master public key, as GNU Taler writes it, not '${exchange.masterPublicKey.toLowerCase()}'!`,
                 merchant({ exchanges: [ { ...exchange, masterPublicKey: exchange.masterPublicKey.toLowerCase() } ] }));

    withMerchant('version-evtaler-exchange-currency-xxx', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, the currency of its exchange XXX: the ISO 4217 code of no currency.',
                 `The currency of the exchange '${exchange.masterPublicKey}' must be an ISO 4217 code, not 'XXX'!`,
                 merchant({ exchanges: [ { ...exchange, currency: 'XXX' } ] }));

    withMerchant('version-evtaler-exchange-name-none', OPERATOR,
                 'DE*GEF names the EV Taler merchant of the example, its exchange without its name.',
                 `The exchange '${exchange.masterPublicKey}' needs its name, as drivers see it!`,
                 merchant({ exchanges: [ without(exchange, 'name') ] }));

    const keyAt = `${gefAt}/signingKeys/0`;
    refuse({ id: 'version-key-usage-unknown', kind: 'version', basis: OPERATOR,
             description: 'A signing key of DE*GEF names the usage zzz besides its own: a usage POI does not know.',
             reason: `The usage 'zzz' of the public key '${at(qa, `${keyAt}/@id`)}' is unknown`,
             document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, { op: 'add', path: `${keyAt}/usages/-`, value: 'zzz' } ]) });

    // ---- Versions: a charging tariff named by no identification of a charging tariff, {operatorId}*T{suffix} (2): the
    //      tariff DE*GEF*T_AC without its T, by itself and by the EVSE template naming it.
    const tariffAt    = named(`${gefAt}/chargingTariffs/0`, 'DE*GEF*T_AC');
    const templateAt  = named(`${gefAt}/EVSETemplates/0`,   'DE*GEF*ET_AC');
    quoted(SPEC, 'identified as `ChargingTariff_Id`, `{operatorId}*T{suffix}` (`DE*GEF*T_AC`)', 'how a charging tariff is identified');
    if (at(qa, `${templateAt}/chargingTariffId`) !== 'DE*GEF*T_AC')
        fail(`QA.json: the EVSE template ${templateAt} names another charging tariff than DE*GEF*T_AC`);
    refuse({ id: 'version-tariff-id-not-of-its-pattern', kind: 'version', basis: `${SPEC}, 2`,
             description: "DE*GEF names its charging tariff DE*GEF*T_AC 'DE*GEF*AC', without the T of {operatorId}*T{suffix}, and so does its EVSE template DE*GEF*ET_AC.",
             reason: "Invalid charging tariff identification 'DE*GEF*AC'!",
             document: patched('published/QA.json', '', [ { op: 'remove', path: '/eTags' }, { op: 'replace', path: `${tariffAt}/@id`, value: 'DE*GEF*AC' },
                                                          { op: 'replace', path: `${templateAt}/chargingTariffId`, value: 'DE*GEF*AC' } ]) });

    // ---- Versions: a key as the content holds it (2, Written forms; 4.1): its timestamps UTC to the millisecond, its key
    //      the deterministic CBOR of its COSE key. The signing key of DE*GEF for price statements and tariffs with its
    //      notAfter or its key written otherwise. The same instant with an offset, and the same key in CBOR that is not
    //      deterministic, keep the eTags of the version as published: written again, the content has them, read as given
    //      it does not. A notAfter of a date only, or null, is another content: without its eTags, as above.
    const WRITTEN   = `${SPEC}, 2, 4.1`;
    const notAfter  = at(qa, `${keyAt}/notAfter`);
    const coseKey   = Buffer.from(at(qa, `${keyAt}/key`), 'base64');
    quoted(SPEC, '- **Timestamps:** UTC to the millisecond, `yyyy-MM-ddTHH:mm:ss.fffZ`, the hour `00` to `23`',            'how a timestamp is written');
    quoted(SPEC, '"key": "<Base64 of the deterministic CBOR of the public COSE key>"',               'how the key of a key is written');
    quoted(SPEC, 'the content holds every value as its entity writes it, read again',               'that the content holds every value as written');
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(notAfter) || Date.parse(notAfter) % 86_400_000 === 0)
        fail(`QA.json: the notAfter of the key ${keyAt} is no timestamp of a time of day, written as POI writes it`);
    if (coseKey[0] !== 0xa3 || coseKey[1] !== 0x01)
        fail(`QA.json: the key ${keyAt} is no COSE key of three parameters, kty first`);

    const inZone    = new Date(Date.parse(notAfter) + 2 * 3_600_000).toISOString().replace('Z', '+02:00');
    const notShort  = Buffer.concat([ Buffer.of(0xa3, 0x18, 0x01), coseKey.subarray(2) ]).toString('base64');
    const keyId     = at(qa, `${keyAt}/@id`);
    const written   = (id, description, reason, keepETags, patch) =>
        refuse({ id, kind: 'version', basis: WRITTEN, description, reason,
                 document: patched('published/QA.json', '', [ ...(keepETags ? [] : [ { op: 'remove', path: '/eTags' } ]), ...patch ]) });

    written('version-key-not-after-offset',  `The signing key of DE*GEF for price statements and tariffs names its notAfter, ${notAfter}, as the same instant with the offset +02:00, ${inZone}; the version keeps its eTags.`,
            `The notAfter of the key '${keyId}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${inZone}'!`,
            true,  [ { op: 'replace', path: `${keyAt}/notAfter`, value: inZone } ]);
    written('version-key-not-after-date',    `The signing key of DE*GEF for price statements and tariffs names its notAfter as a date only, ${notAfter.slice(0, 10)}.`,
            `The notAfter of the key '${keyId}' must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${notAfter.slice(0, 10)}'!`,
            false, [ { op: 'replace', path: `${keyAt}/notAfter`, value: notAfter.slice(0, 10) } ]);
    written('version-key-not-after-null',    'The signing key of DE*GEF for price statements and tariffs names its notAfter as null: neither a timestamp nor left out.',
            `The notAfter of the key '${keyId}' must be a text!`,
            false, [ { op: 'replace', path: `${keyAt}/notAfter`, value: null } ]);
    written('version-key-cbor-not-deterministic', 'The signing key of DE*GEF for price statements and tariffs gives its COSE key with the label 1 (kty) in two bytes, 0x18 0x01, not in its shortest form: CBOR that is not deterministic, of the same key; the version keeps its eTags.',
            `Invalid deterministic CBOR: the key of the public key '${keyId}' is not written as the deterministic CBOR of its COSE key!`,
            true,  [ { op: 'replace', path: `${keyAt}/key`, value: notShort } ]);

    // ---- Versions: the content as its entities write it (2, Written forms): what a reader takes and writes otherwise
    //      would be another text than the one hashed - what the content orders out of its ordinal order, the texts of an
    //      ordered list untrimmed, a list the content leaves out where it is empty given empty, a property given as null,
    //      an embedded object naming its JSON-LD context, a text in languages not keyed by the lower-case code of a known
    //      language, a timestamp not UTC to the millisecond; of a key of a party and of an EV Taler merchant and its
    //      exchanges a property POI does not read, a base URL without its scheme or untrimmed, a currency untrimmed. The
    //      head of the run so changed; where it is the version as published, written again, with its eTags - as the
    //      version with the key of D13 -, else without; the reason in the words of WWCP_POI.TS (`notWrittenAsHeld`).
    const HELD        = `${SPEC}, 2`;
    const dotted      = (pointer) => pointer.split('/').slice(1).reduce((path, token) => /^\d+$/.test(token) ? `${path}[${token}]` : path === '' ? token : `${path}.${token}`, '');
    const notHeld     = (pointer, reason) => `'${dotted(pointer)}' is not written as the content holds it: ${reason}!`;
    const ORDER       = 'its elements are in the order the content holds them in';
    const TRIMMED     = 'the texts of its elements are trimmed';
    const LEFT_OUT    = 'a list without elements is left out';
    const NO_VALUE    = 'a property without a value is left out';
    const NO_CONTEXT  = 'embedded, an object names no JSON-LD context';
    const LANGUAGES   = 'a text in languages names each language as Styx writes it, in lower case, with a text';
    const UTC_MS      = 'a timestamp is UTC to the millisecond, yyyy-MM-ddTHH:mm:ss.fffZ';
    const asHeld      = (id, basis, description, reason, keepETags, patch) =>
        refuse({ id, kind: 'version', basis, description, reason,
                 document: patched('published/QA.json', '', [ ...(keepETags ? [] : [ { op: 'remove', path: '/eTags' } ]), ...patch ]) });
    const ordinally   = (texts) => texts.every((text, index) => index === 0 || texts[index - 1] < text);
    const contextOf   = (file, context) => quoted(file, `"${context}";`, `the JSON-LD context ${context}`) && context;
    const KEY_CS      = 'libs/WWCP_POI/WWCP_POI3/DataStructures/POIPublicKey.cs';
    const TALER_CS    = 'libs/WWCP_POI/WWCP_POI3/DataStructures/EVTalerMerchant.cs';
    const pool2       = named(`${gefAt}/chargingPools/1`, 'DE*GEF*P2');
    const bodies      = at(qa, '/conformityAssessmentBodies');
    const signingKeys = at(qa, `${gefAt}/signingKeys`);
    const identities  = at(qa, `${gefAt}/identityKeys`);
    const poolName    = at(qa, `${pool1}/name`);
    const created2    = at(qa, `${pool2}/created`);
    const bsi         = named('/conformityAssessmentBodies/0', 'BSI');

    quoted(SPEC, '- in the ordinal order of their identifications, as written: embedded entities',                      'that embedded entities are in the ordinal order of their identifications');
    quoted(SPEC, 'the `signingKeys` and `identityKeys` of a party;',                                                     'that the keys of a party are in the ordinal order of their identifications');
    quoted(SPEC, '`features`, `parkingRestrictions`, `services`, `standards`, `nutsCodes`',                              'that predefined values are in the ordinal order of their texts');
    quoted(SPEC, 'every other one trimmed; enumerations by their exact names.',                                         'that predefined values are trimmed');
    quoted(SPEC, '- **Absent values** are left out, also empty arrays, texts and objects',                              'that empty arrays and absent values are left out');
    quoted(SPEC, 'also where the object is embedded and its JSON leaves `@context` out',                                 'that an embedded object leaves its JSON-LD context out');
    quoted(SPEC, '- **Texts:** multi-language texts keyed by the lower-case code of a known language',                  'how a text in languages is keyed');
    quoted(SPEC, 'URLs with their scheme (`https://` unless given)',                                                    'that URLs are written with their scheme');
    quoted(SPEC, 'A reader MUST refuse a version written otherwise, as it refuses a new\n  value written otherwise',          'that a reader refuses a version not written as the content holds it');
    quoted(POOL, 'How charging can be paid: `Free`, `Contract`, `Direct`, `Cash`, `CreditCard`, `DebitCard`, `PrepaidCard`, `SMS`', 'which payment options POI knows');
    if (!ordinally(bodies.map(body => body['@id'])) || !ordinally(signingKeys.map(key => key['@id'])) || !ordinally(identities.map(key => key['@id'])) || identities.length < 2)
        fail('QA.json: the conformity assessment bodies, or the keys of DE*GEF, are not in the ordinal order of their identifications, or DE*GEF has fewer than two identity keys');
    if ('paymentOptions' in at(qa, pool2) || 'description' in at(qa, pool2) || JSON.stringify(Object.keys(poolName)) !== '["en"]' || at(qa, `${bsi}/notifiedFor`).length === 0)
        fail('QA.json: DE*GEF*P2 names payment options or a description, DE*GEF*P1 its name in another language than English, or BSI no legislation');
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(created2))
        fail(`QA.json: DE*GEF*P2 was created at no timestamp written as POI writes it: ${created2}`);

    // What the content orders, out of its order: written again in the order of the version as published.
    asHeld('version-held-bodies-out-of-order', HELD,
           `The conformity assessment bodies in reverse order, ${bodies.map(body => body['@id']).reverse().join(', ')}: not in the ordinal order of their identifications; the version keeps its eTags.`,
           notHeld('/conformityAssessmentBodies', ORDER),
           true,  [ { op: 'replace', path: '/conformityAssessmentBodies', value: [ ...bodies ].reverse() } ]);
    asHeld('version-held-signing-keys-out-of-order', HELD,
           'The signing keys of DE*GEF in reverse order: not in the ordinal order of their identifications; the version keeps its eTags.',
           notHeld(`${gefAt}/signingKeys`, ORDER),
           true,  [ { op: 'replace', path: `${gefAt}/signingKeys`, value: [ ...signingKeys ].reverse() } ]);
    asHeld('version-held-identity-keys-out-of-order', HELD,
           'The identity keys of DE*GEF in reverse order: not in the ordinal order of their identifications; the version keeps its eTags.',
           notHeld(`${gefAt}/identityKeys`, ORDER),
           true,  [ { op: 'replace', path: `${gefAt}/identityKeys`, value: [ ...identities ].reverse() } ]);
    asHeld('version-held-payment-options-out-of-order', `${HELD}; ${POOL}`,
           'DE*GEF*P2 names the payment options SMS and Cash, in this order: not in the ordinal order of their texts.',
           notHeld(`${pool2}/paymentOptions`, ORDER),
           false, [ { op: 'add', path: `${pool2}/paymentOptions`, value: [ 'SMS', 'Cash' ] } ]);
    asHeld('version-held-payment-options-ordinal', `${HELD}; ${POOL}`,
           'DE*GEF*P2 names the payment options bitcoin and SMS, in this order: alphabetical regardless of case, but in their ordinal order an upper-case letter comes before a lower-case one.',
           notHeld(`${pool2}/paymentOptions`, ORDER),
           false, [ { op: 'add', path: `${pool2}/paymentOptions`, value: [ 'bitcoin', 'SMS' ] } ]);

    // The texts of an ordered list untrimmed, a list given empty, a property given as null.
    asHeld('version-held-payment-options-untrimmed', `${HELD}; ${POOL}`,
           "DE*GEF*P2 names the payment option ' Cash', with a space before it: the content holds it trimmed.",
           notHeld(`${pool2}/paymentOptions`, TRIMMED),
           false, [ { op: 'add', path: `${pool2}/paymentOptions`, value: [ ' Cash' ] } ]);
    asHeld('version-held-payment-options-empty', HELD,
           'DE*GEF*P2 names its payment options as an empty array: the content leaves them out; the version keeps its eTags.',
           notHeld(`${pool2}/paymentOptions`, LEFT_OUT),
           true,  [ { op: 'add', path: `${pool2}/paymentOptions`, value: [] } ]);
    asHeld('version-held-signing-keys-empty', HELD,
           'DE*GEF names its signing keys as an empty array: the content leaves them out.',
           notHeld(`${gefAt}/signingKeys`, LEFT_OUT),
           false, [ { op: 'replace', path: `${gefAt}/signingKeys`, value: [] } ]);
    asHeld('version-held-notified-for-none', HELD,
           'BSI names the legislations it is notified for as an empty array: the content leaves them out.',
           notHeld(`${bsi}/notifiedFor`, LEFT_OUT),
           false, [ { op: 'replace', path: `${bsi}/notifiedFor`, value: [] } ]);
    asHeld('version-held-description-null', HELD,
           'DE*GEF*P2 names its description as null: the content leaves an absent value out; the version keeps its eTags.',
           notHeld(`${pool2}/description`, NO_VALUE),
           true,  [ { op: 'add', path: `${pool2}/description`, value: null } ]);

    // An embedded object naming its JSON-LD context; a text in languages not keyed as the content keys it; a timestamp
    // not UTC to the millisecond.
    asHeld('version-held-key-context', HELD,
           'The signing key of DE*GEF for price statements and tariffs, embedded in its party, names its JSON-LD context; the version keeps its eTags.',
           notHeld(keyAt, NO_CONTEXT),
           true,  [ { op: 'add', path: `${keyAt}/@context`, value: contextOf(KEY_CS, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/publicKey/v1') } ]);
    asHeld('version-held-name-language-upper-case', HELD,
           `DE*GEF*P1 names its name by the language EN, in upper case: the content keys it by en; the version keeps its eTags.`,
           notHeld(`${pool1}/name`, LANGUAGES),
           true,  [ { op: 'replace', path: `${pool1}/name`, value: { EN: poolName.en } } ]);
    asHeld('version-held-name-language-unknown', HELD,
           'DE*GEF*P1 names its name also in the language xx, which is no known language; the version keeps its eTags.',
           notHeld(`${pool1}/name`, LANGUAGES),
           true,  [ { op: 'add', path: `${pool1}/name/xx`, value: poolName.en } ]);
    asHeld('version-held-name-language-not-a-text', HELD,
           'DE*GEF*P1 names its name also in German, as the number 5: no text; the version keeps its eTags.',
           notHeld(`${pool1}/name`, LANGUAGES),
           true,  [ { op: 'add', path: `${pool1}/name/de`, value: 5 } ]);
    asHeld('version-held-description-language-number', HELD,
           'The roaming network names its description by the language 10, a number: the content keys it by the lower-case code of a language.',
           notHeld('/description', LANGUAGES),
           false, [ { op: 'replace', path: '/description', value: { 10: at(qa, '/description/en') } } ]);
    asHeld('version-held-created-offset', HELD,
           `DE*GEF*P2 was created at ${created2}, given as the same instant with the offset +02:00; the version keeps its eTags.`,
           notHeld(`${pool2}/created`, UTC_MS),
           true,  [ { op: 'replace', path: `${pool2}/created`, value: new Date(Date.parse(created2) + 2 * 3_600_000).toISOString().replace('Z', '+02:00') } ]);

    // A property of a key POI does not read.
    asHeld('version-held-key-property-unread', HELD,
           'The signing key of DE*GEF for price statements and tariffs names the property x, which a key does not have.',
           `The public key '${keyId}' must not name the property 'x'!`,
           false, [ { op: 'add', path: `${keyAt}/x`, value: 1 } ]);

    // The EV Taler merchant of the example, given as the content does not hold it.
    const another     = { masterPublicKey: `0${exchange.masterPublicKey.slice(1)}`, baseURL: 'https://exchange.example.ch/', currency: 'CHF', name: { en: 'Another Exchange' } };
    const ofExchange  = (error) => `Invalid exchange of an EV Taler merchant: ${error}`;
    if (!(another.masterPublicKey < exchange.masterPublicKey) || !evTaler.merchantBaseURL.startsWith('https://') || !exchange.baseURL.startsWith('https://') || JSON.stringify(Object.keys(exchange.name)) !== '["en"]')
        fail(`${OPERATOR}: the example of an EV Taler merchant is no longer one these vectors change`);

    const heldMerchant = (id, description, reason, changed) =>
        asHeld(id, `${HELD}; ${OPERATOR}`, `DE*GEF names the EV Taler merchant of the example, ${description}.`, reason, false, merchant(changed));

    heldMerchant('version-held-evtaler-context',              'naming its JSON-LD context, embedded in its operator',
                 notHeld(`${gefAt}/evTaler`, NO_CONTEXT),                       { '@context': contextOf(TALER_CS, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/evTalerMerchant/v1') });
    heldMerchant('version-held-evtaler-exchange-context',     'its exchange naming its JSON-LD context, embedded in the merchant',
                 notHeld(`${gefAt}/evTaler/exchanges/0`, NO_CONTEXT),           { exchanges: [ { ...exchange, '@context': contextOf(TALER_CS, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/evTalerExchange/v1') } ] });
    heldMerchant('version-held-evtaler-exchanges-out-of-order', `accepting also the exchange ${another.masterPublicKey} in CHF, after the one of the example: not in the ordinal order of their master public keys`,
                 notHeld(`${gefAt}/evTaler/exchanges`, ORDER),                  { exchanges: [ exchange, another ] });
    heldMerchant('version-held-evtaler-exchange-name-language', 'the name of its exchange by the language EN, in upper case',
                 notHeld(`${gefAt}/evTaler/exchanges/0/name`, LANGUAGES),       { exchanges: [ { ...exchange, name: { EN: exchange.name.en } } ] });
    heldMerchant('version-held-evtaler-property-unread',      'naming the property x, which a merchant does not have',
                 "The EV Taler merchant must not name the property 'x'!",      { x: 1 });
    heldMerchant('version-held-evtaler-exchange-property-unread', 'its exchange naming the property x, which an exchange does not have',
                 ofExchange(`The exchange '${exchange.masterPublicKey}' must not name the property 'x'!`), { exchanges: [ { ...exchange, x: 1 } ] });

    const noScheme    = evTaler.merchantBaseURL.replace('https://', '');
    heldMerchant('version-held-evtaler-merchant-url-no-scheme', `its merchant base URL without its scheme, ${noScheme}`,
                 `The merchant base URL '${noScheme}' is written as '${evTaler.merchantBaseURL}'!`, { merchantBaseURL: noScheme });
    heldMerchant('version-held-evtaler-merchant-url-untrimmed', 'its merchant base URL with a space before and after it',
                 `The merchant base URL ' ${evTaler.merchantBaseURL} ' is written as '${evTaler.merchantBaseURL}'!`, { merchantBaseURL: ` ${evTaler.merchantBaseURL} ` });
    const offersNoScheme = OFFERS_URL.replace('https://', '');
    heldMerchant('version-held-evtaler-offers-url-no-scheme', `where drivers ask for offers without its scheme, ${offersNoScheme}`,
                 `The offers URL '${offersNoScheme}' is written as '${OFFERS_URL}'!`, { offersURL: offersNoScheme });
    heldMerchant('version-held-evtaler-offers-url-untrimmed', 'where drivers ask for offers with a space before and after it',
                 `The offers URL ' ${OFFERS_URL} ' is written as '${OFFERS_URL}'!`, { offersURL: ` ${OFFERS_URL} ` });
    heldMerchant('version-held-evtaler-exchange-url-no-scheme', `the base URL of its exchange without its scheme, ${exchange.baseURL.replace('https://', '')}`,
                 ofExchange(`The base URL '${exchange.baseURL.replace('https://', '')}' of the exchange '${exchange.masterPublicKey}' is written as '${exchange.baseURL}'!`),
                 { exchanges: [ { ...exchange, baseURL: exchange.baseURL.replace('https://', '') } ] });
    asHeld('version-held-qr-code-channels-out-of-order', `${HELD}; libs/WWCP_POI/docs/ChargingPool.md`,
           'The charging pool DE*GEF*P1 names the authentication mode SecureDynamicQRCode given over NFC and BLE: not in the ordinal order of the names of its channels.',
           notHeld(`${pool1}/authenticationModes/0/channels`, ORDER), false, [ { op: 'add', path: `${pool1}/authenticationModes`, value: [ { type: 'SecureDynamicQRCode', channels: [ 'NFC', 'BLE' ] } ] } ]);
    heldMerchant('version-held-evtaler-exchange-currency-untrimmed', `the currency of its exchange with a space before it, ' ${exchange.currency}'`,
                 ofExchange(`The currency ' ${exchange.currency}' of the exchange '${exchange.masterPublicKey}' is written as '${exchange.currency}'!`),
                 { exchanges: [ { ...exchange, currency: ` ${exchange.currency}` } ] });

    readAsWWCP_POI3({ qa, named, patched, refuse, notHeld, gefAt, pool1, pool2, tariffAt, templateAt, bsi, DOCS, HELD, ORDER });

    // ---- Checkpoint proofs (10.4).
    const proof6 = jsonRun('published/QA-proof-revision-6.json');
    refuse({ id: 'checkpointProof-index',     kind: 'checkpointProof', reason: "The proof does not lead to the commits of the checkpoint!", basis: `${SPEC}, 10.4`, description: 'Another position of the commit in the checkpoint.',                                  document: patched('published/QA-proof-revision-6.json', '', [ { op: 'replace', path: '/@index', value: proof6['@index'] === 0 ? 1 : 0 } ]), checkpoint: { file: 'published/QA-checkpoint-0.json', pointer: '' } });
    refuse({ id: 'checkpointProof-path',      kind: 'checkpointProof', reason: "The proof does not lead to the commits of the checkpoint!", basis: `${SPEC}, 10.4`, description: 'Another node on the audit path.',                                                     document: patched('published/QA-proof-revision-6.json', '', [ { op: 'replace', path: '/@auditPath/0', value: '0'.repeat(64) } ]), checkpoint: { file: 'published/QA-checkpoint-0.json', pointer: '' } });
    refuse({ id: 'checkpointProof-revision',  kind: 'checkpointProof', reason: "The proof does not lead to the commits of the checkpoint!", basis: `${SPEC}, 10.4`, description: 'Another revision in the leaf.',                                                        document: patched('published/QA-proof-revision-6.json', '', [ { op: 'replace', path: '/leaf/revision', value: proof6.leaf.revision + 1 } ]), checkpoint: { file: 'published/QA-checkpoint-0.json', pointer: '' } });
    refuse({ id: 'checkpointProof-other',     kind: 'checkpointProof', reason: "The proof is for the checkpoint", basis: `${SPEC}, 10.4`, description: 'The proof against another checkpoint.',                                               document: patched('published/QA-proof-revision-6.json', '', []), checkpoint: { file: 'published/QA-checkpoint-1.json', pointer: '' } });
    // The commit of a leaf named by an identification of another epoch's width: no parse refuses it, both refuse it as it
    // is verified (WWCP_POI.TS since 0d5c01c, as WWCP_POI3).
    refuse({ id: 'checkpointProof-commit-id-of-sha512-width', kind: 'checkpointProof', reason: "The proof does not lead to the commits of the checkpoint!", basis: `${SPEC}, 10.4`,
             description: 'The commit of the leaf named by 128 hexadecimal digits in a checkpoint of SHA-256: an identification of another width does not lead to its commits.',
             document: patched('published/QA-proof-revision-6.json', '', [ { op: 'replace', path: '/leaf/commitId', value: proof6.leaf.commitId.repeat(2) } ]), checkpoint: { file: 'published/QA-checkpoint-0.json', pointer: '' } });
    refuse({ id: 'checkpointProof-commit-id-of-sha384-width', kind: 'checkpointProof', reason: "The proof does not lead to the commits of the checkpoint!", basis: `${SPEC}, 10.4`,
             description: 'The commit of the leaf named by 96 hexadecimal digits in a checkpoint of SHA-256.',
             document: patched('published/QA-proof-revision-6.json', '', [ { op: 'replace', path: '/leaf/commitId', value: proof6.leaf.commitId + proof6.leaf.commitId.slice(0, 32) } ]), checkpoint: { file: 'published/QA-checkpoint-0.json', pointer: '' } });

    // ---- Station proofs (8.4, 8.5): the root, the attestations, their validity.
    const stationProof = 'published/QA-DE-GEF-E1-1-proof.json';
    const sp           = jsonRun(stationProof);
    const signedAt     = sp.attestations.map(attestation => Date.parse(attestation.signedAt)).sort((a, b) => a - b)[0];
    const statedAt     = [ sp.roamingNetwork.operator.keyStatement, ...sp.roamingNetwork.operator.signingKeyCertificates ].map(signed => Date.parse(signed.signedAt)).sort((a, b) => b - a)[0];
    if (!(statedAt < signedAt - 1000))
        fail(`${stationProof}: the key statement and the certificates are not signed a second before the attestations`);
    const validUntil   = sp.attestations.map(attestation => Date.parse(attestation.validUntil)).sort((a, b) => b - a)[0];
    const iso          = (ms) => new Date(ms).toISOString();
    const proofVector  = (id, description, patch, more = {}) => refuse({ id, kind: 'stationProof', basis: `${SPEC}, 8.4, 8.5`, description, document: patched(stationProof, '', patch), trustAnchor: 'published/QA-trustAnchor-mldsa.txt', at: AT, evseId: 'DE*GEF*E1*1', ...more });

    proofVector('stationProof-expired',        'After every attestation ended (validUntil).',                                                        [], { at: iso(validUntil + 1000), reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    proofVector('stationProof-before-signed',  'A second before every attestation was signed, the key statement and the certificates valid: an attestation of the future is no attestation now (csharp-review 7).', [], { at: iso(signedAt - 1000), basis: `${SPEC}, 8.5, Validity; csharp-review 7`, reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    proofVector('stationProof-other-anchor',   'Against the trust anchor of epoch 1, whose identity keys did not sign the key statement of epoch 2.', [], { trustAnchor: 'published/QA-trustAnchor.txt', reason: "The key statement is signed by trusted identity keys of 0 holders, not of 2!" });
    proofVector('stationProof-entity',         'An EVSE the proof gives completely changed: the proof leads to another root.',                       [ { op: 'replace', path: pathOfEVSE(sp, 'DE*GEF*E1*1') + '/maxPower', value: 999999 } ], { reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    proofVector('stationProof-signature',      'The value of every attestation changed.',                                                            sp.attestations.map((attestation, index) => ({ op: 'replace', path: `/attestations/${index}/value`, value: attestation.value.slice(0, 8) + (attestation.value[8] === 'A' ? 'B' : 'A') + attestation.value.slice(9) })), { reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    quoted(SPEC, 'An attestation counts for the proof only where it names the', 'that an attestation counts for the commit and revision it names only');
    proofVector('stationProof-revision',       'Another revision than its attestations name, the commit the same.',                                   [ { op: 'replace', path: '/revision', value: sp.revision + 1 } ], { reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    proofVector('stationProof-commit',         'Another commit than its attestations name.',                                                          [ { op: 'replace', path: '/commitId', value: '0'.repeat(128) } ], { reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    proofVector('stationProof-no-attestations','Without attestations.',                                                                              [ { op: 'replace', path: '/attestations', value: [] } ], { reason: "Valid attestations of trusted keys of 0 holders attest the root" });
    proofVector('stationProof-one-holder',     'With the attestation of one holder only, where the quorum takes more.',                             [ { op: 'replace', path: '/attestations', value: [ sp.attestations[0] ] } ], { reason: "Valid attestations of trusted keys of 1 holder attest the root" });

    // ---- Price statements (12.1): their signature covers what they say.
    refuse({ id: 'priceStatement-price',       kind: 'priceStatement', reason: "The signature of the price statement is invalid", basis: `${SPEC}, 12.1`, description: 'Another price, the signature not.',    document: patched('published/QA-checkpoint-4-priceStatements.json', '/0', [ { op: 'replace', path: '/priceStatus/prices/0/elements/0/priceComponents/0/price', value: 0.01 } ]), keysFrom: { file: 'published/QA-checkpoint-4-snapshot.json', pointer: '/roamingNetwork' } });
    refuse({ id: 'priceStatement-sequence',    kind: 'priceStatement',
             reason: 'A price statement names the digest of the one before it, unless it is the first one of its entity!', basis: `${SPEC}, 12.1`, description: 'Another sequence.',                     document: patched('published/QA-checkpoint-4-priceStatements.json', '/0', [ { op: 'replace', path: '/sequence', value: 7 } ]), keysFrom: { file: 'published/QA-checkpoint-4-snapshot.json', pointer: '/roamingNetwork' } });
    refuse({ id: 'priceStatement-entity',      kind: 'priceStatement', reason: "The signature of the price statement is invalid", basis: `${SPEC}, 12.1`, description: 'Another EVSE.',                         document: patched('published/QA-checkpoint-4-priceStatements.json', '/0', [ { op: 'replace', path: '/entityId', value: 'DE*GEF*E1*2' } ]), keysFrom: { file: 'published/QA-checkpoint-4-snapshot.json', pointer: '/roamingNetwork' } });
    refuse({ id: 'priceStatement-role',        kind: 'priceStatement',
             reason: "A price statement is signed in the role 'chargingStationOperator'!", basis: `${SPEC}, 12.1`, description: 'Signed in the role eMobilityProvider: a price statement is signed in the role chargingStationOperator, refused before its signature is looked at.', document: patched('published/QA-checkpoint-4-priceStatements.json', '/0', [ { op: 'replace', path: '/role', value: 'eMobilityProvider' } ]), keysFrom: { file: 'published/QA-checkpoint-4-snapshot.json', pointer: '/roamingNetwork' } });

    // ---- What a price statement is (12.1), read before its signature is looked at: each a statement of the run with
    //      one property not as 12.1 writes it, refused in the words both give.
    {
        const STATEMENTS = 'published/QA-checkpoint-4-priceStatements.json';
        const statement  = at(jsonRun(STATEMENTS), '/0');
        if (statement.entityType !== 'EVSE' || statement.entityId !== 'DE*GEF*E1*1' || statement.sequence !== 0 || 'previous' in statement ||
            typeof statement.after !== 'string' || statement.signedAt !== statement.validFrom || typeof statement.validUntil !== 'string')
            fail(`${STATEMENTS}/0: no longer the first statement of DE*GEF*E1*1, made after a checkpoint, valid from when it was signed until a later time`);
        const CONTEXT      = quoted(SPEC, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1', 'the JSON-LD context of a price statement');
        const STATUS_CTX   = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusStatement/v1';
        const DIGEST       = sha256(utf8('the statement before'));
        const msBefore     = (iso, ms) => new Date(Date.parse(iso) - ms).toISOString();
        const statementVector = (id, description, reason, patch) =>
            refuse({ id, kind: 'priceStatement', basis: `${SPEC}, 12.1`, description, reason, document: patched(STATEMENTS, '/0', patch), keysFrom: { file: 'published/QA-checkpoint-4-snapshot.json', pointer: '/roamingNetwork' } });

        statementVector('priceStatement-unknown-property',            'Naming a location, which a price statement does not hold.',
                        "Unknown property 'location' of a price statement!",                                                    [ { op: 'add',     path: '/location', value: 'Jena' } ]);
        statementVector('priceStatement-context',                     'Naming the JSON-LD context of a status statement.',
                        `The JSON-LD context of the price statement must be '${CONTEXT}'!`,                                     [ { op: 'replace', path: '/@context', value: STATUS_CTX } ]);
        statementVector('priceStatement-entity-type-operator',        'Of the charging station operator DE*GEF, which is no charging pool, station or EVSE.',
                        'The entity type of a price statement must be ChargingPool, ChargingStation or EVSE!',                 [ { op: 'replace', path: '/entityType', value: 'ChargingStationOperator' }, { op: 'replace', path: '/entityId', value: 'DE*GEF' } ]);
        statementVector('priceStatement-entity-id-of-no-evse',        'Of the EVSE DE*GEF: an identification of an operator, no EVSE.',
                        'Missing or invalid identification of the EVSE of the price statement!',                               [ { op: 'replace', path: '/entityId', value: 'DE*GEF' } ]);
        statementVector('priceStatement-valid-from-without-milliseconds', 'Valid from a time written without milliseconds.',
                        'The beginning of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!',                          [ { op: 'replace', path: '/validFrom', value: statement.validFrom.replace(/\.\d{3}Z$/, 'Z') } ]);
        statementVector('priceStatement-valid-until-offset',          'Valid until the same time written with the offset +00:00.',
                        'The end of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!',                                [ { op: 'replace', path: '/validUntil', value: statement.validUntil.replace('Z', '+00:00') } ]);
        statementVector('priceStatement-sequence-negative',           'Of the sequence -1.',
                        'Missing or invalid sequence!',                                                                         [ { op: 'replace', path: '/sequence', value: -1 } ]);
        statementVector('priceStatement-sequence-text',               'Of the sequence "0", a text.',
                        'Missing or invalid sequence!',                                                                         [ { op: 'replace', path: '/sequence', value: '0' } ]);
        // Beyond the highest sequence, 2^53 - 1, the highest integer every JSON reader holds exactly: one integer beyond
        // it, one beyond 2^63 - 1 (no Int64 any more) and one beyond 2^64 - 1 (no UInt64 any more), each as the vector
        // file writes it, a double printed as JSON.stringify prints it.
        quoted(SPEC, '`sequence` (`0`..`2^53 − 1`)', 'the highest sequence of a price statement');
        for (const [ id, value, written, description ] of [
            [ 'priceStatement-sequence-beyond-2-53', 2 ** 53, '9007199254740992',     'Of the sequence 2^53, one beyond the highest, 2^53 − 1.' ],
            [ 'priceStatement-sequence-beyond-2-63', 2 ** 63, '9223372036854776000',  'Of the sequence 9223372036854776000, beyond 2^63 − 1: no 64-bit signed integer.' ],
            [ 'priceStatement-sequence-beyond-2-64', 2 ** 64, '18446744073709552000', 'Of the sequence 18446744073709552000, beyond 2^64 − 1: no 64-bit unsigned integer.' ] ]) {
            if (JSON.stringify(value) !== written)
                fail(`${id}: the sequence is written as ${JSON.stringify(value)}, not as ${written}`);
            statementVector(id, description, 'Missing or invalid sequence!', [ { op: 'replace', path: '/sequence', value } ]);
        }
        statementVector('priceStatement-previous-at-sequence-0',      'Of the sequence 0, naming the digest of a statement before it.',
                        'A price statement names the digest of the one before it, unless it is the first one of its entity!',  [ { op: 'add',     path: '/previous', value: DIGEST } ]);
        statementVector('priceStatement-previous-uppercase',          'Of the sequence 1, naming the digest of the statement before in uppercase hexadecimal digits.',
                        'The digest of the statement before must be 64 lowercase hexadecimal digits!',                         [ { op: 'replace', path: '/sequence', value: 1 }, { op: 'add', path: '/previous', value: DIGEST.toUpperCase() } ]);
        statementVector('priceStatement-after-not-a-checkpoint',      'Made after "checkpoint 4", which is no identification of a checkpoint.',
                        'The checkpoint a price statement was made after must be a checkpoint identification!',                [ { op: 'replace', path: '/after', value: 'checkpoint 4' } ]);
        statementVector('priceStatement-signed-at-without-milliseconds', 'Signed at a time written without milliseconds.',
                        'The signing timestamp must be written as yyyy-MM-ddTHH:mm:ss.fffZ!',                                  [ { op: 'replace', path: '/signedAt', value: statement.signedAt.replace(/\.\d{3}Z$/, 'Z') } ]);
        statementVector('priceStatement-without-value',               'Without the value of its signature.',
                        'A price statement requires an algorithm, a key identification and a value!',                          [ { op: 'remove',  path: '/value' } ]);
        statementVector('priceStatement-valid-from-before-signed',    'Valid from one millisecond before it was signed.',
                        'A price statement is not valid before it was signed!',                                                 [ { op: 'replace', path: '/validFrom', value: msBefore(statement.signedAt, 1) } ]);
        statementVector('priceStatement-valid-until-before-valid-from', 'Valid until one millisecond before it is valid from.',
                        'A price statement must be valid until after it is valid from!',                                       [ { op: 'replace', path: '/validUntil', value: msBefore(statement.validFrom, 1) } ]);
        quoted(SPEC, 'optional `validUntil` (> `validFrom`)', 'that a statement is valid until after it is valid from');
        statementVector('priceStatement-valid-until-at-valid-from',   'Valid until the instant it is valid from: valid for no time at all.',
                        'A price statement must be valid until after it is valid from!',                                       [ { op: 'replace', path: '/validUntil', value: statement.validFrom } ]);
    }

    // ---- A price status is read before the signature is looked at (12.1): a statement whose price status is none is no
    //      price statement. No patch here leaves the signature valid, so each vector names the words both refuse it in,
    //      those of WWCP_POI3's ChargingPrices and ChargingTariffPrices, as WWCP_POI.TS reads it since 80afec7.
    {
        const STATEMENTS = 'published/QA-checkpoint-4-priceStatements.json';
        const statement  = at(jsonRun(STATEMENTS), '/0');
        const price      = statement.priceStatus.prices[0];
        const P0         = '/priceStatus/prices/0';
        if (Object.keys(statement.priceStatus).join() !== 'prices' || statement.priceStatus.prices.length !== 1 || Object.keys(price).join() !== 'chargingTariffId,elements' ||
            price.chargingTariffId !== 'DE*GEF*T_DC' || price.elements.length !== 1 || price.elements[0].priceComponents.length !== 1)
            fail(`${STATEMENTS}/0: no price status of the prices of DE*GEF*T_DC alone, of one element of one price component`);
        quoted(SPEC, 'refused before its signature is looked at, and so is one without a price status or with one that is none:', 'that a statement without a price status, or with one that is none, is refused');
        quoted(SPEC, 'a price status holds its `prices`, an array, and no other property;',                                       'what a price status holds');
        quoted(SPEC, 'the prices of a charging tariff hold its `chargingTariffId` and its `elements`, and no other property;',     'what the prices of a charging tariff hold');
        quoted(SPEC, 'suffix without case and `*`: `DE*GEF*T_dc` names `DE*GEF*T_DC`;',                                           'that a price status names each charging tariff once');
        quoted(SPEC, 'the `elements` are at least one, each a JSON object read as those of a charging tariff, with at least one price', 'what the elements of the prices of a charging tariff are');
        const PRICES_CONTEXT = quoted(SPEC, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingPrices/v1',       'the JSON-LD context of a price status');
        const TARIFF_CONTEXT = quoted(SPEC, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingTariffPrices/v1', 'the JSON-LD context of the prices of a charging tariff');
        const invalid = (error) => `Invalid price status of the price statement: ${error}`;
        const status  = (id, description, reason, patch) =>
            refuse({ id, kind: 'priceStatement', basis: `${SPEC}, 12.1, 1.1`, description, reason, document: patched(STATEMENTS, '/0', patch), keysFrom: { file: 'published/QA-checkpoint-4-snapshot.json', pointer: '/roamingNetwork' } });

        status('priceStatement-without-price-status',      'Without its price status.',
               'A price statement needs its price status!',                                                                 [ { op: 'remove',  path: '/priceStatus' } ]);
        status('priceStatement-prices-not-an-array',       'Its prices not an array, but the prices of DE*GEF*T_DC alone.',
               invalid('A price status must be a JSON object { prices: [ { chargingTariffId, elements }, … ] }!'),          [ { op: 'replace', path: '/priceStatus/prices', value: price } ]);
        status('priceStatement-status-unknown-property',   'A price status naming a currency, which it does not hold.',
               invalid("Unknown property 'currency' of a price status!"),                                                   [ { op: 'add',     path: '/priceStatus/currency', value: 'EUR' } ]);
        status('priceStatement-status-context',            'A price status naming the JSON-LD context of the prices of a charging tariff.',
               invalid(`The JSON-LD context of a price status must be '${PRICES_CONTEXT}'!`),                               [ { op: 'add',     path: '/priceStatus/@context', value: TARIFF_CONTEXT } ]);
        status('priceStatement-tariff-prices-not-an-object', 'The prices of DE*GEF*T_DC as its identification alone.',
               invalid('The prices of a charging tariff must be a JSON object { chargingTariffId, elements }!'),            [ { op: 'replace', path: P0, value: 'DE*GEF*T_DC' } ]);
        status('priceStatement-tariff-prices-unknown-property', 'The prices of DE*GEF*T_DC naming a currency, which they do not hold.',
               invalid("Unknown property 'currency' of the prices of a charging tariff!"),                                  [ { op: 'add',     path: `${P0}/currency`, value: 'EUR' } ]);
        status('priceStatement-tariff-prices-context',     'The prices of DE*GEF*T_DC naming the JSON-LD context of a price status.',
               invalid(`The JSON-LD context of the prices of a charging tariff must be '${TARIFF_CONTEXT}'!`),              [ { op: 'add',     path: `${P0}/@context`, value: PRICES_CONTEXT } ]);
        status('priceStatement-tariff-id-not-of-its-pattern', "The prices of DE*GEF*T_DC naming it 'DE*GEF*DC', without the T of {operatorId}*T{suffix} (D16).",
               invalid("The prices of a charging tariff need a valid 'chargingTariffId'!"),                                 [ { op: 'replace', path: `${P0}/chargingTariffId`, value: 'DE*GEF*DC' } ]);
        status('priceStatement-tariff-elements-empty',     'The prices of DE*GEF*T_DC without elements.',
               invalid("The prices of the charging tariff 'DE*GEF*T_DC' need their elements as a JSON array, at least one!"), [ { op: 'replace', path: `${P0}/elements`, value: [] } ]);
        status('priceStatement-tariff-element-not-an-object', 'An element of the prices of DE*GEF*T_DC that is a text.',
               invalid('A charging tariff element must be a JSON object!'),                                                 [ { op: 'replace', path: `${P0}/elements/0`, value: 'ENERGY' } ]);
        status('priceStatement-tariff-element-without-price-components', 'An element of the prices of DE*GEF*T_DC without price components.',
               invalid('A charging tariff element needs at least one price component!'),                                   [ { op: 'replace', path: `${P0}/elements/0/priceComponents`, value: [] } ]);

        // The elements written as a charging tariff holds them, as a version holds those of a tariff (12.1, 2), in the
        // words of WWCP_POI3's written form (FirstNotWritten).
        quoted(SPEC, 'the `elements` are written as a charging tariff holds them (section 2, "Written forms"), as a version holds the', 'that the elements of a price status are written as a charging tariff holds them');
        const ELEMENT_CONTEXT = quoted('libs/WWCP_POI/WWCP_POI3/RoamingNetwork/ChargingTariff/ChargingTariffElement.cs', 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingTariffElement/v1', 'the JSON-LD context of a charging tariff element');
        const E0      = `${P0}/elements/0`;
        const written = (path, reason) => invalid(`'${path}' of the prices of the charging tariff 'DE*GEF*T_DC' is not written as a charging tariff holds it: ${reason}!`);
        status('priceStatement-tariff-element-restriction-unknown', 'An element of the prices of DE*GEF*T_DC from 08:00 and to a state of charge of at most 80 %, maxStateOfCharge, a restriction no charging tariff has: a reader not knowing it would price every session from 08:00 so.',
               written('elements[0].restrictions.maxStateOfCharge', 'the content leaves it out'),                          [ { op: 'add',     path: `${E0}/restrictions`, value: { startTime: '08:00', maxStateOfCharge: 80 } } ]);
        status('priceStatement-tariff-element-property-unknown', 'An element of the prices of DE*GEF*T_DC naming the property x, which an element of a charging tariff does not have.',
               written('elements[0].x', 'the content leaves it out'),                                                      [ { op: 'add',     path: `${E0}/x`, value: 1 } ]);
        status('priceStatement-tariff-price-component-property-unknown', 'A price component of the prices of DE*GEF*T_DC naming the property x, which a price component does not have.',
               written('elements[0].priceComponents[0].x', 'the content leaves it out'),                                   [ { op: 'add',     path: `${E0}/priceComponents/0/x`, value: 1 } ]);
        status('priceStatement-tariff-element-restriction-number-text', 'An element of the prices of DE*GEF*T_DC from a power of 11, given as the text "11", which a charging tariff holds as a number.',
               written('elements[0].restrictions.minPower', "the content holds it as '11'"),                               [ { op: 'add',     path: `${E0}/restrictions`, value: { minPower: '11' } } ]);
        status('priceStatement-tariff-element-days-out-of-order', 'An element of the prices of DE*GEF*T_DC on Tuesdays and Mondays, in this order, which a charging tariff holds Monday first.',
               written('elements[0].restrictions.daysOfWeek', 'its elements are in the order the content holds them in'), [ { op: 'add',     path: `${E0}/restrictions`, value: { daysOfWeek: [ 'TUESDAY', 'MONDAY' ] } } ]);
        status('priceStatement-tariff-element-context', 'An element of the prices of DE*GEF*T_DC naming the JSON-LD context of a charging tariff element, which an embedded element does not.',
               written('elements[0]', 'embedded, an object names no JSON-LD context'),                                     [ { op: 'add',     path: `${E0}/@context`, value: ELEMENT_CONTEXT } ]);
        status('priceStatement-tariff-named-twice',        'The prices of DE*GEF*T_DC given twice.',
               invalid("A price status must name the charging tariff 'DE*GEF*T_DC' only once!"),                            [ { op: 'add',     path: '/priceStatus/prices/-', value: price } ]);
        status('priceStatement-tariff-named-twice-spelling', 'The prices of DE*GEF*T_DC given twice, the second time as DE*GEF*T_dc: one charging tariff.',
               invalid("A price status must name the charging tariff 'DE*GEF*T_dc' only once!"),                            [ { op: 'add',     path: '/priceStatus/prices/-', value: { ...price, chargingTariffId: 'DE*GEF*T_dc' } } ]);
    }

    // ---- A price statement names its entity as the roaming network does (12.1): identifications equal without "*",
    //      whitespace and case are one entity with one chain. The statement of the evidence of example A10, made against
    //      revision 15, checked as each implementation has it: taken by a history started from the snapshot of checkpoint
    //      4 of revision 15 (a server, WWCP_POI3), and by a client with the proof of its station the evidence holds,
    //      verified against the trust anchor of epoch 1 when charging began (WWCP_POI.TS).
    quoted(SPEC, 'case, as `DE*GEF*E11` and `DE*GEF*E1*1`, are one entity with one chain; a statement naming it in another', 'that a statement names its entity as the roaming network does');

    const EVIDENCE        = 'driver/evidence-DE_GEF_E1_1.json';
    const CP4             = 'published/QA-checkpoint-4.json';
    const CP4_STATEMENTS  = 'published/QA-checkpoint-4-priceStatements.json';
    const CP4_SNAPSHOT    = 'published/QA-checkpoint-4-snapshot.json';
    const evidence        = jsonRun(EVIDENCE);
    const cp4             = rawRun(CP4);

    if (evidence.priceStatements[0].entityId !== 'DE*GEF*E1*1' || evidence.priceStatements[0].after !== cp4['@id'] ||
        evidence.chargingStationProof.revision !== 15 || jsonRun(CP4_SNAPSHOT).commit.revision !== 15 || jsonRun(CP4_SNAPSHOT).commit['@id'] !== cp4.commitId)
        fail(`${EVIDENCE}: no longer the statement of DE*GEF*E1*1 made after checkpoint 4, of revision 15, with a proof of revision 15`);

    const ofEntity = { snapshot: { file: CP4_SNAPSHOT, pointer: '' }, stationProof: { file: EVIDENCE, pointer: '/chargingStationProof' }, trustAnchor: 'published/QA-trustAnchor.txt', at: evidence.chargingStarted };

    refuse({ id: 'priceStatement-entity-spelling', kind: 'entityPriceStatement', basis: `${SPEC}, 12.1`, description: 'The price statement of the evidence naming its EVSE DE*GEF*E1*1 as DE*GEF*E11, equal to it without "*": one entity, named as the roaming network names it.',
             reason: "The price statement names the EVSE 'DE*GEF*E1*1' as 'DE*GEF*E11': it has to name it as the roaming network does!",
             document: patched(EVIDENCE, '/priceStatements/0', [ { op: 'replace', path: '/entityId', value: 'DE*GEF*E11' } ]), ...ofEntity });
    refuse({ id: 'priceStatement-entity-spelling-case', kind: 'entityPriceStatement', basis: `${SPEC}, 12.1`, description: 'The price statement of the evidence naming its EVSE DE*GEF*E1*1 as de*gef*E1*1, equal to it without case: one entity, named as the roaming network names it.',
             reason: "The price statement names the EVSE 'DE*GEF*E1*1' as 'de*gef*E1*1': it has to name it as the roaming network does!",
             document: patched(EVIDENCE, '/priceStatements/0', [ { op: 'replace', path: '/entityId', value: 'de*gef*E1*1' } ]), ...ofEntity });
    refuse({ id: 'priceStatement-entity-marker-lowercase', kind: 'entityPriceStatement', basis: `${SPEC}, 12.1`, description: 'The price statement of the evidence naming its EVSE de*gef*e1*1: the marker of an EVSE, E, in lowercase, which no identification of an EVSE has - refused as it is read.',
             reason: 'Missing or invalid identification of the EVSE of the price statement!',
             document: patched(EVIDENCE, '/priceStatements/0', [ { op: 'replace', path: '/entityId', value: 'de*gef*e1*1' } ]), ...ofEntity });

    // ---- The price statements a checkpoint names (12.3): no two of one entity, in any spelling, and sequence that differ.
    //      Checkpoint 4 of the run, its tree of statements calculated anew over its three and one more - the first of
    //      DE*GEF*E1*1 named DE*GEF*E11, or with another price -, its @id with it; checked as each implementation has it:
    //      taken along with the checkpoint by a history started from the snapshot of checkpoint 4, commit and checkpoint
    //      signatures unchecked (WWCP_POI3), and checked against the checkpoint (WWCP_POI.TS). The second statement of a
    //      split view is never signed: both refuse it before they look at its signature.
    quoted(SPEC, 'and no two of one entity (12.1) and', 'that a checkpoint names no two statements of one entity and sequence that differ');
    quoted(SPEC, 'sequence differ; it MUST refuse the checkpoint with them otherwise.', 'that a checkpoint names no two statements of one entity and sequence that differ');
    quoted(SPEC, 'identifications, then of their sequences; a leaf is the 32 bytes of the digest of a statement. It is part', 'the leaves of the tree of the price statements of a checkpoint');

    const digestOf     = (statement) => sha256(utf8(canonical({ '@context': CONTEXTS.priceStatement, ...without(statement, 'value') })));
    const statementsIn = (statements) => statements.map(statement => ({ statement, digest: digestOf(statement) })).
                                                    sort((left, right) => (left.statement.entityType < right.statement.entityType ? -1 : left.statement.entityType > right.statement.entityType ? 1 : 0) ||
                                                                          (left.statement.entityId   < right.statement.entityId   ? -1 : left.statement.entityId   > right.statement.entityId   ? 1 : 0) ||
                                                                          (numberOf(left.statement.sequence) - numberOf(right.statement.sequence)) ||
                                                                          (left.digest < right.digest ? -1 : 1));
    const treeOf       = (statements) => ({ '@merkleRoot': mth(hashOf('sha256'), statementsIn(statements).map(({ digest }) => Buffer.from(digest, 'hex'))).toString('hex'), '@size': statements.length });
    const statements4  = rawRun(CP4_STATEMENTS);

    anchor('the tree of the price statements of checkpoint 4', JSON.stringify(treeOf(statements4)), JSON.stringify({ '@merkleRoot': cp4.priceStatements['@merkleRoot'], '@size': numberOf(cp4.priceStatements['@size']) }));
    anchor('the identification of checkpoint 4', checkpointIdOf(cp4, 'sha256'), cp4['@id']);

    const splitView = (id, description, reason, forged) => {
        // The statement as the vector writes it and every reader reads it: JSON, its numbers written as JavaScript writes them.
        const written  = parseRaw(JSON.stringify(forged));
        const tree     = treeOf([ ...statements4, written ]);
        const ordered  = statementsIn([ ...statements4, written ]).map(({ digest }) => digest);
        if (ordered.indexOf(digestOf(statements4[0])) > ordered.indexOf(digestOf(written)))
            fail(`${id}: the second statement of the split view is not checked after the first one`);
        refuse({ id, kind: 'checkpointPriceStatements', basis: `${SPEC}, 12.3`, description, reason,
                 document: patched(CP4, '', [ { op: 'replace', path: '/priceStatements', value: tree }, { op: 'replace', path: '/@id', value: checkpointIdOf({ ...cp4, priceStatements: tree }, 'sha256') } ]),
                 priceStatements: patched(CP4_STATEMENTS, '', [ { op: 'add', path: '/-', value: forged } ]),
                 snapshot: { file: CP4_SNAPSHOT, pointer: '' } });
    };

    const first4       = jsonRun(CP4_STATEMENTS)[0];
    if (first4.entityId !== 'DE*GEF*E1*1' || first4.sequence !== 0)
        fail(`${CP4_STATEMENTS}#/0: no longer the first statement of DE*GEF*E1*1`);

    splitView('checkpoint-price-statements-spelling', 'Checkpoint 4 naming, besides the first statement of DE*GEF*E1*1, one of DE*GEF*E11 of the same sequence: one entity in two spellings, two statements of one sequence.',
              "names two price statements 0 of the EVSE 'DE*GEF*E11'", { ...first4, entityId: 'DE*GEF*E11' });

    // Another price, its digest after the one of the first statement: of one entity and sequence, the statements are in
    // the order of their digests, and the first one of the two is checked before the second one.
    const otherPrice   = [ 0.49, 0.59, 0.69, 0.79, 0.89, 0.99, 0.39, 0.29, 0.19, 0.09, 1.09, 1.19 ].map(price => { const forged = structuredClone(first4); forged.priceStatus.prices[0].elements[0].priceComponents[0].price = price; return forged; }).
                             find(forged => digestOf(parseRaw(JSON.stringify(forged))) > digestOf(rawRun(CP4_STATEMENTS)[0]) && JSON.stringify(forged) !== JSON.stringify(first4)) ?? fail('no other price of a digest after the first statement');
    splitView('checkpoint-price-statements-other-price', `Checkpoint 4 naming, besides the first statement of DE*GEF*E1*1, another one of the same sequence at ${otherPrice.priceStatus.prices[0].elements[0].priceComponents[0].price} €/kWh: two statements of one sequence.`,
              "names two price statements 0 of the EVSE 'DE*GEF*E1*1'", otherPrice);

    // ---- Trust anchors (8.6): the text of the QR code.
    const qr = readRun('published/QA-trustAnchor.txt').trim();
    refuse({ id: 'trustAnchor-prefix',         kind: 'trustAnchor',
             reason: "A trust anchor of another version, 'WWCP/TA-1:', is not read: its QR code starts with 'WWCP/TA-2:'!", basis: `${SPEC}, 8.6`, description: 'Another version of the QR code.',        text: qr.replace('WWCP/TA-2:', 'WWCP/TA-1:') });
    refuse({ id: 'trustAnchor-truncated',      kind: 'trustAnchor', reason: 'The QR code of a trust anchor is not Base45:', basis: `${SPEC}, 8.6`, description: 'The QR code without its last characters.', text: qr.slice(0, -3) });
    refuse({ id: 'trustAnchor-base45',         kind: 'trustAnchor', reason: "The QR code of a trust anchor is not Base45", basis: `${SPEC}, 8.6`, description: 'A character that is no Base45.',           text: qr.slice(0, 20) + 'a' + qr.slice(21) });

    return vectorFile(
        `WWCP POI 3 SPECIFICATION.md (libs/WWCP_POI); documents of test-vectors/runs/${RUN}`,
        'Documents an implementation must refuse: a document of the run with a JSON patch (RFC 6902, add/replace/remove) applied, a time it is checked at, or a text. "kind" says what is checked; "basis" where the specification says so, or "(proposed)" where it does not say so yet.',
        { run: `runs/${RUN}`, vectors: ids(vectors, 'refusals') });

}

/** The JSON pointer of an EVSE the proof gives completely. */
function pathOfEVSE(proof, evseId) {
    const search = (node, path) => {
        if (Array.isArray(node)) {
            for (let i = 0; i < node.length; i++) { const found = search(node[i], `${path}/${i}`); if (found) return found; }
            return undefined;
        }
        if (node === null || typeof node !== 'object')
            return undefined;
        if (node['@id'] === evseId && path.includes('/EVSEs/'))
            return path;
        for (const [ key, value ] of Object.entries(node)) { const found = search(value, `${path}/${key.replaceAll('~', '~0').replaceAll('/', '~1')}`); if (found) return found; }
        return undefined;
    };
    return search(proof, '') ?? fail(`the proof gives no EVSE ${evseId} completely`);
}


export { refusalVectors };
