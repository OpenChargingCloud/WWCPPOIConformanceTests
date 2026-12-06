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

import { createHash } from 'node:crypto';
import { SPEC, anchor, fail } from '../lib/config.mjs';
import { coseKeyOf, ed25519, ed25519Verify, fromBase45, sha256, sha512, utf8 } from '../lib/crypto.mjs';
import { canonical, cborOf, eTagsOf, effectiveTreeOf, etagText, parseRaw } from '../lib/encoding.mjs';
import { ids, quoted, vectorFile } from '../lib/io.mjs';
import { changeSetIdOf, changeSetSignatureInput, commitIdOf, commitSignatureInput, trustAnchorOfQRCode } from '../lib/poi.mjs';


// =====================================================================================================================
//  3. The examples of SPECIFICATION.md, section 6
// =====================================================================================================================

function specificationVectors() {

    const S = (text, what) => quoted(SPEC, text, what);

    const content        = S('{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1","@id":"rn1","chargingStationOperators":[{"@id":"DE*GEF","chargingPools":[{"@id":"DE*GEF*P1","chargingStations":[{"@id":"DE*GEF*S1","EVSEs":[{"@id":"DE*GEF*E1*1","created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","maxPower":22000,"maxVoltage":230.5}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Charging Station Operator \'DE*GEF\'"}}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Example"}}', 'the content of the example');
    const eTags          = [ S('json:sha256:hex:5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108', 'the json ETag'),
                             S('cbor:sha256:hex:567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d', 'the cbor ETag'),
                             S('effectiveTree:sha256:hex:84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a', 'the effectiveTree ETag') ];

    anchor('the json ETag of the content', 'json:sha256:hex:' + sha256(utf8(content)), eTags[0]);

    // Section 8.2: the skeletons bottom-up and their digests, SHA-256(0x00 || skeleton).
    const skeletons = [
        [ 'EVSE',                      '{"@id":"DE*GEF*E1*1","created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","maxPower":22000,"maxVoltage":230.5}', 'f37f52daaf5db8a3db648ac8ea7f3ef9955a1afff133803d1a9ff84b99fdc443' ],
        [ 'charging station',          '{"@id":"DE*GEF*S1","EVSEs":{"@merkleRoot":"f37f52daaf5db8a3db648ac8ea7f3ef9955a1afff133803d1a9ff84b99fdc443","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}', 'd111c66efd73a1ff910cf674270046cfe3b6a2e0cab85034993df80025623f40' ],
        [ 'charging pool',             '{"@id":"DE*GEF*P1","chargingStations":{"@merkleRoot":"d111c66efd73a1ff910cf674270046cfe3b6a2e0cab85034993df80025623f40","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}', '8d4f6ed9ca2ffabf1862488a9cff9c8a224a86a247a9bb48b33751d0df5042fe' ],
        [ 'charging station operator', '{"@id":"DE*GEF","chargingPools":{"@merkleRoot":"8d4f6ed9ca2ffabf1862488a9cff9c8a224a86a247a9bb48b33751d0df5042fe","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Charging Station Operator \'DE*GEF\'"}}', 'd76ebfb110df2bf7c0db6194f69dc563ab2349189580ccfa0a1292e71d90d3fd' ],
        [ 'roaming network, the root', '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1","@id":"rn1","chargingStationOperators":{"@merkleRoot":"d76ebfb110df2bf7c0db6194f69dc563ab2349189580ccfa0a1292e71d90d3fd","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Example"}}', '84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a' ],
    ].map(([ what, skeleton, digest ], index) => {
        S(skeleton, `the skeleton of the ${what}`);
        S(digest,   `the digest of the ${what}`);
        anchor(`the digest of the skeleton of the ${what}`, sha256(Buffer.concat([ Buffer.of(0), utf8(skeleton) ])), digest);
        return { id: `spec-6-skeleton-${index + 1}`, description: `The skeleton of the ${what} and its digest SHA-256(0x00 || skeleton) (8.2).`, skeleton, hashAlgorithm: 'sha256', digest };
    });

    anchor('the root of the tree is the effectiveTree ETag', 'effectiveTree:sha256:hex:' + skeletons[4].digest, eTags[2]);

    // What section 7 calculates of a version, for the version of section 6.
    anchor('the cbor ETag of the content',  'cbor:sha256:hex:' + sha256(cborOf(parseRaw(content))),                 eTags[1]);
    anchor('the effective tree of the content', 'effectiveTree:sha256:hex:' + effectiveTreeOf(parseRaw(content), 'sha256'), eTags[2]);

    // The ETags of a content calculated here (3.1): of its canonical JSON, of its deterministic CBOR, its effectiveTree;
    // the three anchored on the content of the example.
    const eTagTextsOf = (version) => eTagsOf(version).map((eTag, index) => etagText(eTag, `the ETag ${index} of a content`));

    anchor('the ETags of the content of the example', eTagTextsOf(parseRaw(content)).join(', '), eTags.join(', '));

    // Custom data (section 2) is held as given: numbers with their decimal places and of any size, texts as texts, also
    // those that look like timestamps, in every time zone, nested as given; so is the custom data of an address
    // (csharp-review 20, 21). The content of the example, one of its entities giving custom data, and its ETags.
    S('places (`1.50`), and texts as texts, also those that look like timestamps, in every time zone; so is the custom', 'that custom data is held as given');

    const basis = `${SPEC}, section 2 (custom data)`;

    const customDataContent = (name, description, review, change) => {
        const version = parseRaw(content);
        const [ operator ] = version.chargingStationOperators, [ pool ] = operator.chargingPools, [ station ] = pool.chargingStations, [ evse ] = station.EVSEs;
        change({ network: version, operator, pool, station, evse });
        return { id: `spec-2-custom-data-${name}`, description, basis: `${basis}; csharp-review ${review}`, content: canonical(version), eTags: eTagTextsOf(version) };
    };

    const customDataContents = [
        customDataContent('decimals', 'The EVSE of the example with custom data of decimals: their decimal places kept (1.50, 0.10, 0.000), and digits a binary floating-point number does not hold.', 20,
                          ({ evse })     => evse.customData     = parseRaw('{"beyondDouble":0.1000000000000000055511151231,"manyDigits":12345678901234567.123456789,"negative":-0.5,"price":0.39,"scale":1.50,"small":0.0000001,"tenth":0.10,"zero":0.000}')),
        customDataContent('integers', 'The charging station of the example with custom data of integers beyond the safe integers of a binary floating-point number, beyond 64 bits and beyond the mantissa of a decimal.', 20,
                          ({ station })  => station.customData  = parseRaw('{"beyond64Bits":18446744073709551616,"beyondDouble":9007199254740993,"decimalMax":79228162514264337593543950335,"huge":123456789012345678901234567890123456789,"negative":-9223372036854775809,"uint64Max":18446744073709551615}')),
        customDataContent('texts', 'The charging pool of the example with custom data of texts that look like timestamps, in UTC, with an offset and without one, or like numbers: texts, in every time zone.', 20,
                          ({ pool })     => pool.customData     = parseRaw('{"date":"2026-10-26","negativeOffset":"2026-10-26T07:00:00-05:00","noZone":"2026-10-26T12:00:00","number":"1.50","offset":"2026-10-26T14:00:00+02:00","reading":"1.10 kWh","utc":"2026-10-26T12:00:00Z","utcMillis":"2026-10-26T12:00:00.000Z"}')),
        customDataContent('address', 'The charging station operator of the example with an address giving custom data: a decimal, an integer beyond 64 bits and a timestamp with an offset, kept with the address.', 21,
                          ({ operator }) => operator.address    = parseRaw('{"city":{"de":"Jena"},"country":"DEU","customData":{"floorArea":120.50,"meterId":18446744073709551616,"openedAt":"2026-10-26T08:00:00+01:00"},"houseNumber":"1a","postalCode":"07745","street":"Tatzendpromenade"}')),
        customDataContent('nested', 'The roaming network of the example with custom data of a JSON-LD context, objects and arrays nesting decimals, integers, texts that look like timestamps, and booleans.', 20,
                          ({ network })  => network.customData  = parseRaw('{"@context":"https://example.org/contexts/custom/v1","readings":[1.50,"1.10 kWh",18446744073709551616,true,"2026-10-26T14:00:00+02:00"],"tariff":{"currency":"EUR","price":0.390,"validFrom":"2026-10-26T00:00:00+01:00"}}')),
    ];

    // Identifications: the digest of the canonical JSON of a commit without its @id (5.1, 11.3).
    const genesisContent = S('{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","eTags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"],["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"]],"revision":0,"roamingNetworkId":"rn1"}', 'the content of the genesis commit');
    const genesisId      = S('498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a', 'the identification of the genesis commit');
    const epoch2Content  = S('{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","eTags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"],["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"]],"epoch":2,"profiles":{"canonicalization":"styx-canonical-json-v1","checkpoint":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1","commit":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","identificationHash":"sha512","priceStatement":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1","signatureAlgorithms":["Ed25519","ML-DSA-65"]},"revision":0,"roamingNetworkId":"rn1"}', 'the content of the genesis of epoch 2');
    const epoch2Id       = S('ae070918e0d75696682a5d28ecf31216ef8b87a4872740facc3f5945b1c0d9616b1ddaa131d472016d08b2418e4c206700a2d2f9056f977731f4272fe26b8b34', 'the identification of the genesis of epoch 2');

    anchor('the identification of the genesis commit',  sha256(utf8(genesisContent)), genesisId);
    anchor('the identification of the genesis of epoch 2', sha512(utf8(epoch2Content)), epoch2Id);

    const commits = [
        { id: 'spec-6-commit-genesis', description: 'The genesis commit: the SHA-256 of its content (5.1).',                                                        commit: { '@id': genesisId, ...JSON.parse(genesisContent) }, content: genesisContent, hashAlgorithm: 'sha256', commitId: genesisId },
        { id: 'spec-6-commit-epoch-2', description: 'The genesis of a second epoch: SHA-512 identifications, Ed25519 and ML-DSA-65 (11.3).',                            commit: { '@id': epoch2Id,  ...JSON.parse(epoch2Content)  }, content: epoch2Content,  hashAlgorithm: 'sha512', commitId: epoch2Id },
    ];

    // Keys, thumbprints and signatures (4.1, 5.4, 8.5, 8.6, 12.1), all Ed25519 of the private seeds the section names.
    const keys = {
        leader:  { seed: S('101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f', 'the seed of the leader key'),        publicKey: S('d3bocLkzVPKgskwj8qNsxOgOIjIYwbl5Jv3QGDlqK5s=', 'the leader key') },
        rno:     { seed: S('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'the seed of the attestation key'),   publicKey: S('Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=', 'the attestation key') },
        alpha:   { seed: S('303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f', 'the seed of the identity key'),      publicKey: S('i7BOHBuD3d8xH1vN33xQ7ePAgC9H7HluKhMc9BKY2fM=', 'the identity key') },
        beta:    { seed: S('707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f', 'the seed of the identity key of Beta'), publicKey: undefined },
        gef:     { seed: S('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f', 'the seed of the price statement key'), publicKey: S('JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=', 'the price statement key') },
    };

    for (const [ name, key ] of Object.entries(keys)) {
        const derived = ed25519(key.seed).publicKey;
        if (key.publicKey !== undefined)
            anchor(`the public key of the seed of '${name}'`, derived, key.publicKey);
        key.publicKey = derived;
    }

    // The COSE keys (RFC 9052, OKP) the section gives and their RFC 9679 thumbprints, the @ids of POI keys. With exactly
    // the required members, a COSE key in deterministic CBOR is the thumbprint input itself.
    const coseKeys = [
        [ 'the identity key of DE*RNO, of Alpha', 'owEBIAYhWCCLsE4cG4Pd3zEfW83ffFDt48CAL0fseW4qExz0EpjZ8w==', '1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802', keys.alpha.publicKey ],
        [ 'the identity key of Beta',             'owEBIAYhWCAc5WpIyC/5kWKhS8VEYSZ05dYfuTF+ZdQFV4D9vLTcNQ==', 'a287cebcd93b836a712b6393a914a86e63516d401285f3c642f734a28146f83f', keys.beta.publicKey ],
        [ 'the signing key of Alpha',             'owEBIAYhWCAprLrhQbzK8LIuGpTTTQvHNh5SbQv+EsiXlLyTIpZt1w==', 'ea671729aa29c6140b5129b8d59e13fd9fbd4b96e37b3c5185fb11c3eeeac554', keys.rno.publicKey ],
    ].map(([ what, cose, id, publicKey ], index) => {
        S(cose, `the COSE key of ${what}`);
        S(id,   `the @id of ${what}`);
        const bytes = Buffer.from(cose, 'base64');
        anchor(`the thumbprint of ${what}`, sha256(bytes), id);
        anchor(`the raw public key in the COSE key of ${what}`, bytes.subarray(bytes.length - 32).toString('base64'), publicKey);
        return { id: `spec-6-key-${index + 1}`, description: `The COSE key of ${what} and its RFC 9679 thumbprint, its @id (4.1).`, coseKey: cose, keyId: id, algorithm: 'Ed25519', rawPublicKey: publicKey };
    });

    S('8cb46c0f98440da34ad4af304431f76c7cb7462fa8fdfd5d6261dc685809220d', 'the @id of the price statement key');

    const signed = [
        [ 'the leader signature of the genesis commit (5.4)', keys.leader, '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v1","algorithm":"Ed25519","commit":{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","@id":"498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a","eTags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"],["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"]],"revision":0,"roamingNetworkId":"rn1"},"keyId":"leader","role":"leader","signedAt":"2026-10-12T12:00:00.000Z","signer":"leader.example.org"}', 'x/h7//+MgkH18ljzmyXAIoirilwduHRjK9j/9/vKZIOPyO2Ir1eSbvfFkj1kSy9TwTIeMdqLAU22aOj7g1cGAA==' ],
        [ 'the attestation of the genesis commit (8.5)',      keys.rno,    '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/attestation/v1","algorithm":"Ed25519","commitId":"498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a","eTag":["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"],"keyId":"rno","revision":0,"roamingNetworkId":"rn1","role":"roamingNetworkOperator","signedAt":"2026-10-17T18:00:00.000Z","signer":"DE*RNO","validUntil":"2026-10-17T18:15:00.000Z"}', 'enreFD6NAwKbGJBHryNsNNtgFn2wbVlI+w1PqplrkNzmnFSMPrvRp+AC1XVmUdeZ6jYh9BD1VoP/Iihq2YJ1CA==' ],
        [ 'the key statement of DE*RNO (8.6)',               keys.alpha,  '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3","algorithm":"Ed25519","identityKeys":[{"@id":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","key":"owEBIAYhWCCLsE4cG4Pd3zEfW83ffFDt48CAL0fseW4qExz0EpjZ8w=="}],"keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","minConsensus":1,"roamingNetworkId":"rn1","roamingNetworkOperatorId":"DE*RNO","signedAt":"2026-10-17T00:00:00.000Z","validUntil":"2026-11-16T00:00:00.000Z"}', 'ismqBONH+YxKTywJdYYovEUT6JkZQ4t0xl3nGB8cJTfn3d7hTX/PoUjO+518kESsmgHuRZ4aenyMRutWKfinCw==' ],
        [ 'the key statement of a quorum, by Alpha (4.1, 8.6)', keys.alpha, '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3","algorithm":"Ed25519","identityKeys":[{"@id":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","holder":"Alpha","key":"owEBIAYhWCCLsE4cG4Pd3zEfW83ffFDt48CAL0fseW4qExz0EpjZ8w=="},{"@id":"a287cebcd93b836a712b6393a914a86e63516d401285f3c642f734a28146f83f","holder":"Beta","key":"owEBIAYhWCAc5WpIyC/5kWKhS8VEYSZ05dYfuTF+ZdQFV4D9vLTcNQ=="}],"keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","minConsensus":2,"roamingNetworkId":"rn1","roamingNetworkOperatorId":"DE*RNO","signedAt":"2026-10-17T00:00:00.000Z","validUntil":"2026-11-16T00:00:00.000Z"}', 'FZyTQgtDgx3qvcVnBwQU0c4iyNT4CLIWXg1Lr/oF/YLMyRNwZXuWIhwusnDim5eW7++hApGcyrbeGruURLGQAg==' ],
        [ 'the certificate of a signing key of Alpha (8.6)',  keys.alpha,  '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/signingKeyCertificate/v2","algorithm":"Ed25519","keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","roamingNetworkOperatorId":"DE*RNO","signedAt":"2026-10-17T00:00:00.000Z","signingKey":{"@id":"ea671729aa29c6140b5129b8d59e13fd9fbd4b96e37b3c5185fb11c3eeeac554","holder":"Alpha","key":"owEBIAYhWCAprLrhQbzK8LIuGpTTTQvHNh5SbQv+EsiXlLyTIpZt1w==","notAfter":"2027-10-17T00:00:00.000Z","usages":["party"]}}', 'QndT4IDJA/YPtnq47eZKRvELDUDEiXkEe9qHTzgIkjwNYPhkKuaTksr8iOb4aqahqS/+QSzcjJVx0M6bz5jICg==' ],
        [ 'the price statement of DE*GEF*E1*1 (12.1)',        keys.gef,    '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1","algorithm":"Ed25519","entityId":"DE*GEF*E1*1","entityType":"EVSE","keyId":"8cb46c0f98440da34ad4af304431f76c7cb7462fa8fdfd5d6261dc685809220d","priceStatus":{"prices":[{"chargingTariffId":"DE*GEF*T1","elements":[{"priceComponents":[{"price":0.39,"stepSize":1,"type":"ENERGY"}]}]}]},"roamingNetworkId":"rn1","role":"chargingStationOperator","sequence":0,"signedAt":"2026-10-19T11:59:58.000Z","signer":"DE*GEF","validFrom":"2026-10-19T12:00:00.000Z","validUntil":"2026-10-19T12:15:00.000Z"}', 'On32sQ3JD5yUHL3CDnc0XA9+wpfEVw9wvXF3exh+rpcWOmBoD/tuvFBmNcolWWV5lOxF54JC5aJ0PmX9gPERAw==' ],
    ];

    // The signature of Beta on the key statement of the quorum: the same input with its own keyId (8.6).
    const betaInput = signed[3][2].replace('"keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","minConsensus"', '"keyId":"a287cebcd93b836a712b6393a914a86e63516d401285f3c642f734a28146f83f","minConsensus"');
    signed.push([ 'the key statement of a quorum, by Beta (4.1, 8.6)', keys.beta, betaInput, 'IAYgeNI2NS/atdxYZW8ty/1IjBUTTqmkjE0tgW3fjs+3xDbaIhZrsHLWVV9y7MyMrD2K8zKpJ2w1P0DNzjo1Dw==' ]);

    // A commit signature naming the signatures of its change set (commitSignature/v2, 5.4): a change set signed by alpha,
    // beta and gamma, the leader signing over those of alpha and gamma. Its change set and commit identified, the
    // signatures of alpha and gamma it holds made of their seeds, and its input calculated as the generator signs a
    // commit, the same whether the commit holds the signature of beta or not.
    {
        const input        = S('{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v2","algorithm":"Ed25519","changeSetSignatures":["alpha","gamma"],"commit":{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","@id":"80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476","changeSet":{"@id":"c4ec27782f88544d59e3a778cd3fd165b0cef76eaf868132aebe1c426c1367f1","afterETags":[["json","sha256","hex","e1dd51bdced17d4e18f61fa384ba3a80b1c50348a51d1bda5726ce391cd59dda"],["cbor","sha256","hex","860d40352dbd5e159c29632854d0f3b728fc9519105b64f9eb564defe1ed2838"]],"beforeETags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"]],"changes":[{"entityId":"rn1","entityType":"RoamingNetwork","kind":"UpdateProperty","newValue":"https://rno.example/data","oldValue":null,"propertyName":"dataSource"}],"createdAt":"2026-10-12T12:30:00.000Z","roamingNetworkId":"rn1","signatures":[{"algorithm":"Ed25519","keyId":"alpha","value":"QkFJ/W4Yy4JK0/mQupdWfXkcpCHUtFOu/yA8sVxyrh0D8UlZZGnV/7j8/Xc82OkT+N/hThojdwU9c0zHBvgjBw=="},{"algorithm":"Ed25519","keyId":"gamma","value":"55NArhj/en7gWw91ZOxGjzMvu+FqIDf4ch7qluaFGcMO/v2ZdwjISGUIlX69wEzNwSoovu3ChfwVU9bs7HHDCQ=="}]},"eTags":[["json","sha256","hex","e1dd51bdced17d4e18f61fa384ba3a80b1c50348a51d1bda5726ce391cd59dda"],["cbor","sha256","hex","860d40352dbd5e159c29632854d0f3b728fc9519105b64f9eb564defe1ed2838"],["effectiveTree","sha256","hex","7c1904731924aa204a337b38bc0c3bbd5ed19fe063b7ea997bcbaeb6ed8bdb07"]],"parentIds":["498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a"],"revision":1,"roamingNetworkId":"rn1"},"keyId":"leader","role":"leader","signedAt":"2026-10-12T13:00:00.000Z","signer":"leader.example.org"}', 'the signature input of a commit signature naming the signatures of its change set');
        const commit       = JSON.parse(input).commit;
        const changeSet    = commit.changeSet;
        anchor('the identification of the change set of the commit signature naming its signatures', changeSetIdOf(changeSet), S('c4ec27782f88544d59e3a778cd3fd165b0cef76eaf868132aebe1c426c1367f1', 'the identification of that change set'));
        anchor('the identification of the commit of the commit signature naming its signatures', commitIdOf(commit, 'sha256'), S('80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476', 'the identification of that commit'));
        anchor('the parent of the commit of the commit signature naming its signatures', commit.parentIds[0], genesisId);
        const csKeys       = Object.fromEntries([ [ 'alpha', '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f' ],
                                                  [ 'beta',  '707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f' ],
                                                  [ 'gamma', '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f' ] ]
                                 .map(([ keyId, seed ]) => [ keyId, ed25519(S(seed, `the seed of the key ${keyId} signing the change set`)) ]));
        const signedBy     = (keyId) => ({ algorithm: 'Ed25519', keyId, value: csKeys[keyId].sign(changeSetSignatureInput(changeSet, { algorithm: 'Ed25519', keyId })) });
        for (const signature of changeSet.signatures)
            anchor(`the signature of the change set by ${signature.keyId}`, signedBy(signature.keyId).value, signature.value);
        const fields       = { role: 'leader', signer: 'leader.example.org', signedAt: S('2026-10-12T13:00:00.000Z', 'when the leader signed'), algorithm: 'Ed25519', keyId: 'leader', changeSetSignatures: [ 'alpha', 'gamma' ] };
        const holdingBeta  = { ...commit, changeSet: { ...changeSet, signatures: [ 'alpha', 'beta', 'gamma' ].map(signedBy) } };
        anchor('the signature input of the commit signature naming alpha and gamma, of the commit holding them',      commitSignatureInput(fields, commit),      input);
        anchor('the signature input of the commit signature naming alpha and gamma, of the commit holding beta too', commitSignatureInput(fields, holdingBeta), input);
        signed.push([ 'a leader signature naming the signatures of alpha and gamma of the change set of its commit (5.4)', keys.leader, input, 'HbXICPFSojEsAljuUhBFu/ap1DMjdt02m91TBpBaW1lScuIcdlWVDIfyqNIbAcbdsDg8zD/fuwYPVnkMiuDrCA==' ]);
    }

    /** A key as POI writes it: its COSE key in Base64 and its @id, the RFC 9679 thumbprint; and its raw bytes. */
    const publicKeyOf = (raw) => ({ coseKey: coseKeyOf(raw), keyId: sha256(Buffer.from(coseKeyOf(raw), 'base64')), rawPublicKey: raw });

    for (const key of coseKeys)
        anchor(`the COSE key of ${key.description}`, coseKeyOf(key.rawPublicKey), key.coseKey);

    const signatures = signed.map(([ what, key, input, value ], index) => {
        if (key !== keys.beta)
            S(input, `the signature input of ${what}`);
        S(value, `the signature value of ${what}`);
        anchor(`the Ed25519 signature of ${what}`, ed25519(key.seed).sign(input), value);
        if (!ed25519Verify(key.publicKey, input, value))
            fail(`anchor: the signature of ${what} does not verify`);
        return { id: `spec-6-signature-${index + 1}`, description: `The signature input of ${what}, its value and the key, Ed25519.`, algorithm: 'Ed25519', ...publicKeyOf(key.publicKey), privateSeed: key.seed, input, value };
    });

    // The same signatures must fail for an input of one more byte, and for a value of another signature.
    const invalidSignatures = [
        { id: 'spec-6-signature-invalid-1', description: 'The leader signature over its input with one more space.',           algorithm: 'Ed25519', ...publicKeyOf(keys.leader.publicKey), input: signatures[0].input + ' ', value: signatures[0].value },
        { id: 'spec-6-signature-invalid-2', description: 'The value of the attestation for the input of the leader signature.', algorithm: 'Ed25519', ...publicKeyOf(keys.leader.publicKey), input: signatures[0].input,       value: signatures[1].value },
        { id: 'spec-6-signature-invalid-3', description: 'The attestation verified with the key of the leader.',               algorithm: 'Ed25519', ...publicKeyOf(keys.leader.publicKey), input: signatures[1].input,       value: signatures[1].value },
    ];

    // Price statement digest (12.1): the SHA-256 of its signature input, "value" left out; the statement with "value"
    // added, which sorts last.
    const priceStatement = signatures[5].input.slice(0, -1) + `,"value":"${signatures[5].value}"}`;
    const priceDigest    = S('4cecb5d6ef7506ad518455d13d958c6b892d9fe8e70d1d7901f6fc5aa1d0f880', 'the digest of the price statement');
    anchor('the digest of the price statement', sha256(utf8(signatures[5].input)), priceDigest);

    // The trust anchor (8.6): its JSON form and its QR code.
    const trustAnchorJSON = S('{"@id":"rn1","@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2","urls":["https://hub.example/poi/RNs/rn1","https://mirror.example/poi/RNs/rn1"],"keys":["1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802"],"name":{"en":"Example"}}', 'the trust anchor');
    const qrCode          = S('WWCP/TA-2:*+KJ684VC:KE:A6/PD-FF$FGW24.+U3M0-$O1JV%LLP-T2OR-7U%J0WP7ZXAW7RI33:PKFFMRD0..DF$D4IK1$CM2D$9FQ$DTVDMVC.KE5REG8FA9DIWENPEJ/5B9DOICB$CBECP9ESZCS9EHDDAIACPE:KEJB6XF4MWEW9E0G7 :5*ED0LEPJEB$CBECP9ESZCS9EHDDAIACPE:KE3B6D68-3E7WEBAFB9FA9DIWENPEJ/5/3E1$C+%5 8D$KEZED:1DRPC34E.TCUPCG/DB$CLWE10684F98E0LEBECZEDV2D7$CK4F-KE/:56LE QEAC8NPC04E00651', 'the QR code of the trust anchor');
    const decoded         = trustAnchorOfQRCode(qrCode);
    anchor('the trust anchor of the QR code', canonical(parseRaw(JSON.stringify(decoded))), canonical(parseRaw(trustAnchorJSON)));
    anchor('the CBOR of the QR code', String(fromBase45(qrCode.slice('WWCP/TA-2:'.length)).length), S('223 bytes', 'the size of the CBOR').split(' ')[0]);

    return vectorFile(
        'WWCP POI 3 SPECIFICATION.md, section 6, and section 2 on custom data (libs/WWCP_POI/SPECIFICATION.md)',
        'The examples of the specification, every value as written there: the content of a version, its ETags and its effective tree, identifications, keys, signatures, a price statement and a trust anchor; and the content of the example with custom data, held as given (section 2), its ETags calculated here.',
        {
            contents:          ids([ { id: 'spec-6-content', description: 'The content of the example version, its canonical JSON, and its ETags (2, 3, 8.2).', content, eTags }, ...customDataContents ], 'specification (contents)'),
            skeletons,
            commits,
            keys:              coseKeys,
            signatures,
            invalidSignatures,
            priceStatements:   [ { id: 'spec-6-price-statement', description: 'The price statement of DE*GEF*E1*1 with its value, and its digest (12.1).', statement: priceStatement, digest: priceDigest } ],
            trustAnchors:      [ { id: 'spec-6-trust-anchor', description: 'The trust anchor of the example at two servers, its JSON form and its QR code (8.6).', json: trustAnchorJSON, qrCode, roamingNetworkId: decoded['@id'], urls: decoded.urls, keys: decoded.keys, minConsensus: decoded.minConsensus ?? 1 } ],
        });

}

export { specificationVectors };
