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

import { CONTEXT, CSHARP, SPEC, TYPESCRIPT, anchor, deviation, fail, without } from '../lib/config.mjs';
import { coseKeyOf, ed25519, ed25519Verify, sha256, utf8, verifiesWith } from '../lib/crypto.mjs';
import { CHILD_PARENTS, RAW, canonical, childArrays, effectiveTreeOf, hashOf, mth, numberOf, parseRaw } from '../lib/encoding.mjs';
import { ids, quoted, vectorFile } from '../lib/io.mjs';
import { INVALID_SIGNATURE, chainControlOf, keyOf, seedOf } from '../lib/poi.mjs';
import { keyStatementRefusals, operatorRefusals } from './key-statements.mjs';
import { offerRefusals } from './offer-refusals.mjs';
import { trustAnchorVectors } from './trust-anchors.mjs';


// =====================================================================================================================
//  4. Trust: station proofs of the example network, signed with the keys of section 6
// =====================================================================================================================
//
// The roaming network rn1 of section 6, its operator DE*RNO now with the quorum of section 6 - the identity keys of
// Alpha and Beta, minConsensus 2, the key statement both signed - and a signing key of each holder, certified by the
// identity key of its holder: the one of Alpha is the attestation key of section 6, the one of Beta of a seed of its
// own. Where Alpha holds a second identity key, of a seed of its own, it names two holders of the trust anchor. A station proof of DE*GEF*S1 as section 6 gives it, with attestations of its root, and variants of it, each
// signed anew: what the trust rules of 8.4 to 8.6 take and refuse. Ed25519 signatures are deterministic, and so is
// every byte below.


function trustVectors() {

    const S = (text, what) => quoted(SPEC, text, what);

    const seeds = {
        alphaIdentity:  S('303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f', 'the seed of the identity key of Alpha'),
        betaIdentity:   S('707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f', 'the seed of the identity key of Beta'),
        alphaSigning:   S('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'the seed of the signing key of Alpha'),
        betaSigning:    '505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f',
        outsider:       'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',
        alphaIdentity2: 'd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef',
        forgedBeta:     'b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf',
        gammaIdentity:  'e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
    };

    const key = (seed, more = {}) => {
        const pair = ed25519(seed);
        const cose = coseKeyOf(pair.publicKey);
        const id   = sha256(Buffer.from(cose, 'base64'));
        return { ...pair, id, json: { '@id': id, key: cose, ...more } };
    };

    const alphaIdentity = key(seeds.alphaIdentity, { holder: 'Alpha' });
    const betaIdentity  = key(seeds.betaIdentity,  { holder: 'Beta' });
    const outsider      = key(seeds.outsider,      { holder: 'Beta' });
    const alphaIdentity2 = key(seeds.alphaIdentity2, { holder: 'Alpha' });

    /** The same key, its holder named otherwise. */
    const namedAs = (identity, holder) => ({ ...identity, json: { ...identity.json, holder } });

    /** Keys as a key statement and the roaming network operator write them: in the order of their @ids. */
    const inOrder = (keys) => [ ...keys ].sort((left, right) => left.id < right.id ? -1 : left.id > right.id ? 1 : 0).map(identity => identity.json);

    anchor('the identity key of Alpha', alphaIdentity.id, S('1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802', 'its @id'));
    anchor('the identity key of Beta',  betaIdentity.id,  S('a287cebcd93b836a712b6393a914a86e63516d401285f3c642f734a28146f83f', 'its @id'));

    const signingKey = (seed, holder, more = {}) => key(seed, { notAfter: '2027-10-17T00:00:00.000Z', holder, usages: [ 'party' ], ...more });

    /** A signed object of POI: its fields, signed as the canonical JSON of them with its context, algorithm and keyId. */
    const signedBy = (signer, context, fields) => {
        const algorithm = signer.algorithm ?? 'Ed25519';
        const input     = canonical({ '@context': context, algorithm, keyId: signer.id, ...fields });
        return { algorithm, keyId: signer.id, value: signer.sign(input) };
    };

    const keyStatement = ({ operatorId = 'DE*RNO', signers = [ alphaIdentity, betaIdentity ], identityKeys = [ alphaIdentity, betaIdentity ], networkId = 'rn1' } = {}) => {
        const fields = { roamingNetworkId: networkId, roamingNetworkOperatorId: operatorId, identityKeys: inOrder(identityKeys), minConsensus: 2,
                         signedAt: '2026-10-17T00:00:00.000Z', validUntil: '2026-11-16T00:00:00.000Z' };
        return { ...fields, signatures: signers.map(signer => signedBy(signer, CONTEXT + 'keyStatement/v3', fields)) };
    };

    const certificate = (signing, certifier, { operatorId = 'DE*RNO' } = {}) => {
        const fields = { roamingNetworkOperatorId: operatorId, signedAt: '2026-10-17T00:00:00.000Z', signingKey: signing.json };
        return { ...fields, ...signedBy(certifier, CONTEXT + 'signingKeyCertificate/v2', fields) };
    };

    const alphaSigning   = signingKey(seeds.alphaSigning, 'Alpha');
    const betaSigning    = signingKey(seeds.betaSigning,  'Beta');
    const certificates   = [ certificate(alphaSigning, alphaIdentity), certificate(betaSigning, betaIdentity) ];

    // The anchors: the key statement of the quorum and the certificate of section 6 are those this scenario makes.
    {
        const statement = keyStatement();
        anchor('the signature of Alpha on the key statement of the quorum', statement.signatures[0].value, S('FZyTQgtDgx3qvcVnBwQU0c4iyNT4CLIWXg1Lr/oF/YLMyRNwZXuWIhwusnDim5eW7++hApGcyrbeGruURLGQAg==', 'it'));
        anchor('the signature of Beta on the key statement of the quorum',  statement.signatures[1].value, S('IAYgeNI2NS/atdxYZW8ty/1IjBUTTqmkjE0tgW3fjs+3xDbaIhZrsHLWVV9y7MyMrD2K8zKpJ2w1P0DNzjo1Dw==', 'it'));
        anchor('the certificate of the signing key of Alpha', certificates[0].value, S('QndT4IDJA/YPtnq47eZKRvELDUDEiXkEe9qHTzgIkjwNYPhkKuaTksr8iOb4aqahqS/+QSzcjJVx0M6bz5jICg==', 'it'));
    }

    // The tree of DE*GEF as section 6 gives it, its digest the one of section 6: only the operator of the network is new.
    const evse        = { '@id': 'DE*GEF*E1*1', maxPower: 22000, maxVoltage: { [RAW]: '230.5' }, created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z' };
    const leafOf      = (entity) => ({ '@size': 1, '@leaves': [ { '@index': 0, '@auditPath': [], '@entity': entity } ] });
    const stationOf   = (e)      => ({ '@id': 'DE*GEF*S1', created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z', EVSEs: [ e ] });
    const operatorOf  = (e)      => ({ '@id': 'DE*GEF', name: { en: S("Charging Station Operator 'DE*GEF'", 'the name of DE*GEF') }, created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z',
                                       chargingPools: leafOf({ '@id': 'DE*GEF*P1', created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z', chargingStations: leafOf(stationOf(e)) }) });
    const gefDigest   = S('d76ebfb110df2bf7c0db6194f69dc563ab2349189580ccfa0a1292e71d90d3fd', 'the digest of DE*GEF');

    const rnoOf = ({ statement = keyStatement(), certificates: certified, identityKeys = [ alphaIdentity, betaIdentity ] }) => ({
        '@id': 'DE*RNO', name: { en: 'Roaming Network Operator' }, minConsensus: 2,
        keyStatement: statement, signingKeyCertificates: certified, identityKeys: inOrder(identityKeys),
        created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z',
    });

    const networkOf = (rno, e = evse) => ({
        '@context': CONTEXT + 'v1', '@id': 'rn1', name: { en: 'Example' }, created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z',
        operator: rno, chargingStationOperators: leafOf(operatorOf(e)),
    });

    // The root (8.2): bottom-up, each child array of one child pruned to the digest of that child, SHA-256(0x00 ||
    // skeleton), which is the root of the array; the roaming network operator, its keys and certificates are part of
    // the skeleton of the network.
    const digestOf = (skeleton) => sha256(Buffer.concat([ Buffer.of(0), utf8(canonical(skeleton)) ]));
    const pruned   = (digest)   => ({ '@merkleRoot': digest, '@size': 1 });
    const only     = (array)    => array['@leaves'][0]['@entity'];

    const rootOf = (network) => {
        const operator  = only(network.chargingStationOperators);
        const pool      = only(operator.chargingPools);
        const station   = only(pool.chargingStations);
        const stationD  = digestOf({ ...station,  EVSEs:                    pruned(digestOf(station.EVSEs[0])) });
        const poolD     = digestOf({ ...pool,     chargingStations:         pruned(stationD) });
        const operatorD = digestOf({ ...operator, chargingPools:            pruned(poolD) });
        return            digestOf({ ...network,  chargingStationOperators: pruned(operatorD) });
    };

    anchor('the digest of DE*GEF, as section 6 gives it', (() => { const network = networkOf(undefined); const operator = only(network.chargingStationOperators);
                                                                    const pool = only(operator.chargingPools); const station = only(pool.chargingStations);
                                                                    return digestOf({ ...operator, chargingPools: pruned(digestOf({ ...pool, chargingStations: pruned(digestOf({ ...station, EVSEs: pruned(digestOf(station.EVSEs[0])) })) })) }); })(),
           gefDigest);

    // The same root for the network of section 6, which has no operator: the anchor for rootOf().
    {
        const { operator: _, ...plain } = networkOf(undefined);
        anchor('the root of the network of section 6', rootOf(plain), S('84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a', 'the root'));
    }

    // The commit the proofs name: of no published history. A proof names it, its attestations sign it; a verifier of
    // a proof does not recalculate it.
    const commitId = sha256(utf8('WWCPPOIConformanceTests: the commit of the station proofs of poi-trust.json'));

    const attestation = (signer, root, { at = '2026-10-17T18:00:00.000Z', until = '2026-10-17T18:15:00.000Z', role = 'roamingNetworkOperator', subject, networkId = 'rn1' } = {}) => {
        const fields = { roamingNetworkId: networkId, commitId, revision: 0, eTag: [ 'effectiveTree', 'sha256', 'hex', root ], role, signer: 'DE*RNO', signedAt: at,
                         ...(until === null ? {} : { validUntil: until }), ...(subject === undefined ? {} : { subject }) };
        return { ...fields, ...signedBy(signer, CONTEXT + 'attestation/v1', fields) };
    };

    const proofText = (network, attestations) =>
        canonical({ '@context': CONTEXT + 'proof/v1', hashAlgorithm: 'sha256', commitId, revision: 0, roamingNetwork: network, attestations });

    /** A proof of the station: a network, and the attestations `attest` makes of its root. */
    const proofOf = ({ network = networkOf(rnoOf({ certificates })), attest = (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root) ] } = {}) => {
        const root = rootOf(network);
        return { text: proofText(network, attest(root)), root };
    };

    const trustAnchor = ({ keys = [ alphaIdentity.id, betaIdentity.id ], minConsensus = 2 } = {}) =>
        canonical({ '@id': 'rn1', '@context': CONTEXT + 'trustAnchor/v2', urls: [ 'https://hub.example/poi/RNs/rn1', 'https://mirror.example/poi/RNs/rn1' ], keys, minConsensus, name: { en: 'Example' } });

    // Why a proof is refused, where it is that too few holders attest its root: in the words both give. A reason given as
    // a function is one of the root the proof leads to.
    const attested = (holders, quorum = 2) => (root) =>
        `Valid attestations of trusted keys of ${holders} ${holders === 1 ? 'holder' : 'holders'} attest the root effectiveTree:sha256:hex:${root} of the proof, not of ${quorum}!`;

    const vectors = [];
    const vector  = (id, expected, description, basis, { proof = proofOf(), anchor: trust = trustAnchor(), at = '2026-10-17T18:05:00.000Z', reason, ...more } = {}) =>
        vectors.push({ id: `trust-${id}`, description, basis, expected, trustAnchor: trust, at, evseId: 'DE*GEF*E1*1', root: `effectiveTree:sha256:hex:${proof.root}`, proof: proof.text,
                       ...(reason === undefined ? {} : { reason: typeof reason === 'function' ? reason(proof.root) : reason }), ...more });

    const B = (section) => `${SPEC}, ${section}`;

    const withKey = (signing, certifier = betaIdentity) =>
        proofOf({ network: networkOf(rnoOf({ certificates: [ certificates[0], certificate(signing, certifier) ] })), attest: (root) => [ attestation(alphaSigning, root), attestation(signing, root) ] });

    vector('valid',                'accepted', 'Attested by the signing keys of both holders, each certified by the identity key of its holder, which the trust anchor pins; within the validity of the attestations.', B('8.4 to 8.6'));
    vector('expired',              'refused',  'A minute after the attestations ended (validUntil).', B('8.5'), { reason: attested(0), at: '2026-10-17T18:16:00.000Z' });
    vector('future',               'refused',  'A second before the attestations were signed, the key statement and the certificates valid: an attestation of the future is no attestation now.', `${B('8.5, Validity')}; csharp-review 7`,
           { reason: attested(0), at: '2026-10-17T17:59:59.000Z' });
    vector('one-holder',           'refused',  'Attested by Alpha only, where the quorum takes two holders.', B('8.5, Trust'),
           { reason: attested(1), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root) ] }) });
    vector('one-holder-twice',     'refused',  'Attested twice by the signing key of Alpha: one holder.', B('8.5, Trust'),
           { reason: attested(1), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(alphaSigning, root, { at: '2026-10-17T18:01:00.000Z', until: '2026-10-17T18:16:00.000Z' }) ] }) });
    vector('subject',              'refused',  'Alpha attests the root, Beta only the digest of DE*GEF (a subject): a subject attests one entity, not the root, and does not count for the proof.', `${B('8.5, Subject')}; csharp-review 6`,
           { reason: attested(1), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root, { subject: { entityType: 'ChargingStationOperator', entityId: 'DE*GEF', digest: gefDigest } }) ] }) });
    vector('role',                 'refused',  'Beta attests the root in the role of a witness: the roaming network operator attests its versions.', `${B('8.5')}; csharp-review 6`,
           { reason: attested(1), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root, { role: 'witness' }) ] }) });
    vector('no-valid-until',       'refused',  'Attestations without validUntil, two weeks later, the key statement and the certificates still valid: an attestation gives its validUntil, so that none is valid forever.', `${B('8.5, Validity')}; csharp-review 7`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root, { until: null }), attestation(betaSigning, root, { until: null }) ] }), at: '2026-11-01T00:00:00.000Z',
             reason: 'Invalid attestation 0: The end of the validity must be given, written as yyyy-MM-ddTHH:mm:ss.fffZ!' });
    vector('a-day',                'accepted', 'Attestations valid for 24 hours, the longest an attestation is valid, an hour before they end.', `${B('8.5, Validity')}; csharp-review 7`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root, { until: '2026-10-18T18:00:00.000Z' }), attestation(betaSigning, root, { until: '2026-10-18T18:00:00.000Z' }) ] }), at: '2026-10-18T17:00:00.000Z' });
    vector('too-long',             'refused',  'Attestations valid for 24 hours and a millisecond, checked within them: an attestation is valid for 24 hours at most.', `${B('8.5, Validity')}; csharp-review 7`,
           { reason: 'An attestation is valid for 24 hours at most, not', proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root, { until: '2026-10-18T18:00:00.001Z' }), attestation(betaSigning, root, { until: '2026-10-18T18:00:00.001Z' }) ] }) });
    vector('certificate-operator', 'refused',  'The certificate of the signing key of Beta names another roaming network operator.', `${B('8.6')}; csharp-review 19`,
           { reason: attested(1), proof: proofOf({ network: networkOf(rnoOf({ certificates: [ certificates[0], certificate(betaSigning, betaIdentity, { operatorId: 'DE*XYZ' }) ] })) }) });
    vector('statement-operator',   'refused',  'The key statement names another roaming network operator.', `${B('8.6')}; csharp-review 19`,
           { reason: "The key statement is one of the roaming network operator 'DE*XYZ', not of 'DE*RNO'!", proof: proofOf({ network: networkOf(rnoOf({ statement: keyStatement({ operatorId: 'DE*XYZ' }), certificates })) }) });
    vector('usage',                'refused',  'The signing key of Beta may sign tariffs only, not for the party.', B('8.5, Trust; 4.1'),
           { reason: attested(1), proof: withKey(signingKey(seeds.betaSigning, 'Beta', { usages: [ 'tariffs' ] })) });
    vector('key-expired',          'refused',  'The signing key of Beta expired before it attested (notAfter).', B('8.6'),
           { reason: attested(1), proof: withKey(signingKey(seeds.betaSigning, 'Beta', { notAfter: '2026-10-17T12:00:00.000Z' })) });
    vector('key-ended',            'refused',  'The signing key of Beta ended (notAfter) after it attested and before the time checked, its attestation still valid: the key of an attestation is valid when it attested and when it is checked, its signedAt being the choice of its signer.', `${B('8.5, Validity; 8.6')}; csharp-review 7`,
           { reason: attested(1), proof: withKey(signingKey(seeds.betaSigning, 'Beta', { notAfter: '2026-10-17T18:02:00.000Z' })) });
    vector('certified-by-other',   'refused',  'The signing key of Beta certified by the identity key of Alpha: each holder certifies its own signing keys only.', B('8.6'),
           { reason: attested(1), proof: withKey(betaSigning, alphaIdentity) });
    vector('uncertified',          'refused',  'Beta attests with a key no certificate names.', B('8.5, Trust'),
           { reason: attested(1), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(signingKey(seeds.outsider, 'Beta'), root) ] }) });
    vector('anchor-other-keys',    'refused',  'A trust anchor pinning other identity keys.', B('8.6'),
           { reason: 'The key statement is signed by trusted identity keys of 1 holder, not of 2!', anchor: trustAnchor({ keys: [ outsider.id, betaIdentity.id ] }) });
    vector('anchor-quorum-1',      'refused',  'A trust anchor of minConsensus 1, Alpha alone attesting: the quorum of the key statement, two, is the larger.', B('8.6'),
           { reason: attested(1), anchor: trustAnchor({ minConsensus: 1 }), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root) ] }) });
    vector('other-network',        'refused',  'Beta attests a version of another roaming network.', B('8.5'),
           { reason: attested(1), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root, { networkId: 'rn2' }) ] }) });
    vector('entity',               'refused',  'The EVSE changed after the attestations: the proof leads to another root than they attest.', B('8.4'),
           { reason: attested(0), proof: (() => { const signed = rootOf(networkOf(rnoOf({ certificates }))); const changed = networkOf(rnoOf({ certificates }), { ...evse, maxPower: 350000 });
                             return { text: proofText(changed, [ attestation(alphaSigning, signed), attestation(betaSigning, signed) ]), root: rootOf(changed) }; })() });
    vector('signature',            'refused',  'The signature of Beta replaced by the one of Alpha.', B('8.5'),
           { reason: attested(1), proof: proofOf({ attest: (root) => { const alpha = attestation(alphaSigning, root); return [ alpha, { ...attestation(betaSigning, root), value: alpha.value } ]; } }) });

    // The holders of a quorum are counted as the trust anchor names them, never as a key statement or a key names itself
    // (csharp-review 1): the trust anchor names the two identity keys of Alpha as one holder.
    const alphaTwice  = trustAnchor({ keys: [ [ alphaIdentity.id, alphaIdentity2.id ].sort(), betaIdentity.id ] });
    const forgedBeta  = signingKey(seeds.forgedBeta, 'Beta');

    vector('holder-keys',          'accepted', 'The trust anchor names the two identity keys of Alpha as one holder, the key statement names both as keys of Alpha and is signed by the second one and by Beta; attested by Alpha and Beta.', B('8.6, Trust anchor'),
           { anchor: alphaTwice,
             proof:  proofOf({ network: networkOf(rnoOf({ statement:     keyStatement({ identityKeys: [ alphaIdentity, alphaIdentity2, betaIdentity ], signers: [ alphaIdentity2, betaIdentity ] }),
                                                          certificates,
                                                          identityKeys:  [ alphaIdentity, alphaIdentity2, betaIdentity ] })) }) });
    vector('holder-renamed',       'refused',  'Alpha names its second identity key as one of Beta in a key statement it signs with both, certifies a signing key of "Beta" with that key and attests with both signing keys: the trust anchor names both identity keys as one holder, the statement names their holders otherwise and is refused.', `${B('8.6, Verification')}; csharp-review 1`,
           { reason: `The key statement names the holder of the trusted identity key '${alphaIdentity2.id}' otherwise than it is trusted!`, anchor: alphaTwice,
             proof:  (() => { const identityKeys = [ alphaIdentity, namedAs(alphaIdentity2, 'Beta'), betaIdentity ];
                              return proofOf({ network: networkOf(rnoOf({ statement: keyStatement({ identityKeys, signers: [ alphaIdentity, alphaIdentity2 ] }), certificates: [ certificates[0], certificate(forgedBeta, alphaIdentity2) ], identityKeys })),
                                               attest:  (root) => [ attestation(alphaSigning, root), attestation(forgedBeta, root) ] }); })() });
    vector('holder-unnamed-key',   'refused',  'The key statement, signed by Alpha and Beta, names the second identity key of Alpha only; the operator names the first one as one of "Beta", which certifies a signing key of "Beta": the trust anchor names that key as one of Alpha, so its attestation counts for Alpha, and Alpha alone attests.', `${B('8.6, Verification')}; csharp-review 1`,
           { reason: attested(1), anchor: alphaTwice,
             proof:  proofOf({ network: networkOf(rnoOf({ statement:     keyStatement({ identityKeys: [ alphaIdentity2, betaIdentity ], signers: [ alphaIdentity2, betaIdentity ] }),
                                                          certificates:  [ certificate(alphaSigning, alphaIdentity2), certificate(forgedBeta, namedAs(alphaIdentity, 'Beta')) ],
                                                          identityKeys:  [ namedAs(alphaIdentity, 'Beta'), alphaIdentity2, betaIdentity ] })),
                               attest:  (root) => [ attestation(alphaSigning, root), attestation(forgedBeta, root) ] }) });


    // ---- The key statements of an operator one after the other (8.6, Succession) ---------------------------------------
    //
    // What a server gives as the key statements of DE*RNO, the oldest first, checked against identity keys a verifier
    // trusts per holder: Alpha alone, Beta joining, Gamma joining, Gamma leaving again. Each case is calculated here
    // first, as TryVerifyChain of WWCP_POI3 does it and in its words (`chainControl`): a case that does not hold as it
    // claims stops the generator.

    const gammaIdentity = key(seeds.gammaIdentity, { holder: 'Gamma' });
    const identities    = [ alphaIdentity, betaIdentity, gammaIdentity, alphaIdentity2, outsider ];
    const publicKeyOf   = (id) => identities.find(identity => identity.id === id)?.publicKey ?? fail(`no identity key ${id}`);
    const ofSection6    = (id) => identities.some(identity => identity.id === id);

    const UNTIL = '2027-10-17T00:00:00.000Z';

    const statementOf = ({ keys, minConsensus, signedAt, signers, validUntil = UNTIL, networkId = 'rn1', operatorId = 'DE*RNO' }) => {
        const fields = { roamingNetworkId: networkId, roamingNetworkOperatorId: operatorId, identityKeys: inOrder(keys), minConsensus, signedAt, validUntil };
        return { ...fields, signatures: signers.map(signer => signedBy(signer, CONTEXT + 'keyStatement/v3', fields)) };
    };

    // The Ed25519 keys of section 6 by their raw public keys, the others of the 24 algorithms of section 4 by their COSE keys.
    const chainControl = chainControlOf((identityKey, signature, input) => ofSection6(identityKey['@id'])
                                                                              ? signature.algorithm === 'Ed25519' && Buffer.from(signature.value, 'base64').toString('base64') === signature.value &&
                                                                                ed25519Verify(publicKeyOf(identityKey['@id']), input, signature.value)
                                                                              : verifiesWith(signature.algorithm, identityKey.key, input, signature.value) === true);

    const chains = [];

    /** A chain of key statements against the identity keys trusted per holder: taken with the holders of the last one, or refused for the reason the control gives. */
    const chain = (id, expected, description, basis, statements, trusted, { at = '2026-10-21T00:00:00.000Z', minConsensus, otherIdentityKeys, reason, reasons, ...more } = {}) => {

        let holderOf, error;

        try { holderOf = chainControl(statements, trusted.map(holder => holder.map(identity => identity.id)), { minConsensus, at, otherIdentityKeys: otherIdentityKeys?.map(identity => identity.json) }); }
        catch (thrown) { error = thrown.message; }

        if ((error === undefined) !== (expected === 'accepted'))
            fail(`trust chain-${id}: expected ${expected}, the control ${error === undefined ? 'takes it' : `refuses it: ${error}`}`);

        // What both implementations say; a signature that does not verify each words its own way, unless given as both
        // say it (reason) or as each does (reasons), after what the control says.
        const said = error?.replace(INVALID_SIGNATURE, '').trimEnd();
        for (const given of [ reason, ...Object.values(reasons ?? {}) ].filter(given => given !== undefined))
            if (error === undefined || !given.startsWith(said))
                fail(`trust chain-${id}: the reason "${given}" does not follow the one of the control, "${said}"`);

        chains.push({ id: `chain-${id}`, description, basis, expected,
                      ...(error === undefined ? {} : reasons !== undefined ? { reasons } : { reason: reason ?? said }),
                      keyStatements:  canonical({ keyStatements: statements }),
                      trustedHolders: trusted.map(holder => holder.map(identity => identity.id)),
                      ...(minConsensus      === undefined ? {} : { minConsensus }),
                      at,
                      ...(otherIdentityKeys === undefined ? {} : { otherIdentityKeys: otherIdentityKeys.map(identity => canonical(identity.json)) }),
                      ...(holderOf          === undefined ? {} : { holderOf }),
                      ...more });

    };

    const A = alphaIdentity, Be = betaIdentity, G = gammaIdentity, A2 = alphaIdentity2;

    const s1  = statementOf({ keys: [ A ],        minConsensus: 1, signedAt: '2026-10-17T00:00:00.000Z', signers: [ A ] });
    const s2  = statementOf({ keys: [ A, Be ],    minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A, Be ] });
    const s3  = statementOf({ keys: [ A, Be, G ], minConsensus: 2, signedAt: '2026-10-19T00:00:00.000Z', signers: [ A, Be ] });
    const s4  = statementOf({ keys: [ A, Be ],    minConsensus: 2, signedAt: '2026-10-20T00:00:00.000Z', signers: [ A, Be ] });
    // Gamma leaves: Alpha and Gamma decide it, the quorum before, and Alpha and Beta sign as the quorum after.
    const s4g = statementOf({ keys: [ A, Be ],    minConsensus: 2, signedAt: '2026-10-20T00:00:00.000Z', signers: [ A, G, Be ] });

    const C  = `${B('8.6, Succession')}; WWCP_POI3 RoamingNetworkKeyStatement.TryVerifyChain`;
    const CV = `${B('8.6, Verification and Succession')}; WWCP_POI3 RoamingNetworkKeyStatement.TryVerifyChain, WWCP_POI 5219653`;

    chain('anchor-of-the-first',        'accepted', 'Alpha alone, Beta joining, Gamma joining, against Alpha trusted alone, as a trust anchor of the first statement names it: each statement signed by the quorum before and by its own.', C,
          [ s1, s2, s3 ], [ [ A ] ]);
    chain('anchor-of-the-second',       'accepted', 'The same statements against Alpha and Beta trusted, two of two: the first statement, signed by one holder, is passed over, the second is the trusted ground, the third follows it.', C,
          [ s1, s2, s3 ], [ [ A ], [ Be ] ], { minConsensus: 2 });
    chain('anchor-of-the-last',         'accepted', 'The same statements against the three holders of today, two of three.', C,
          [ s1, s2, s3 ], [ [ A ], [ Be ], [ G ] ], { minConsensus: 2 });
    chain('one-statement',              'accepted', 'The last statement alone against the three holders of today: a chain of one is a single statement.', C,
          [ s3 ], [ [ A ], [ Be ], [ G ] ], { minConsensus: 2 });
    chain('one-statement-older-anchor', 'refused',  'The last statement alone against Alpha trusted alone, whom the statement names with a quorum of two: its own minConsensus is the larger, and nothing leads from the one holder trusted to it.', C,
          [ s3 ], [ [ A ] ]);
    chain('a-statement-left-out',       'accepted', 'The first and the third statement, without the second: Alpha alone, the quorum of the first, signed the third, as its own quorum of Alpha and Beta did. A server may leave statements out, never add keys the quorum before did not sign.', C,
          [ s1, s3 ], [ [ A ] ]);
    chain('a-holder-leaves',            'accepted', 'Gamma leaves: a fourth statement names Alpha and Beta again, signed by both, two of the three holders before and its own quorum.', C,
          [ s1, s2, s3, s4 ], [ [ A ] ]);
    chain('signed-by-the-one-leaving',  'accepted', 'Gamma leaves, and the statement without it carries its signature, next to those of Alpha and Beta: a signature of an identity key of the statement before that it names no longer, found among the keys of the one before.', CV,
          [ s1, s2, s3, s4g ], [ [ A ] ]);
    chain('decided-by-the-one-leaving', 'accepted', 'Gamma leaves by the decision of Alpha and Gamma, two of the three holders before, where Beta signs as the second holder of the statement after: signed by Alpha, Gamma and Beta, it follows the one before by Alpha and Gamma as by Alpha and Beta.', CV,
          [ s3, s4g ], [ [ A ], [ Be ], [ G ] ], { minConsensus: 2 });
    chain('signer-not-named-alone',     'accepted', 'The statement without Gamma that Gamma signed too, alone, against Alpha and Beta trusted: the signature by a key neither the statement names nor the verifier was given is passed over and counts for nothing, those of Alpha and Beta make the quorum.', CV,
          [ s4g ], [ [ A ], [ Be ] ], { minConsensus: 2 });
    chain('signer-not-named-given',     'accepted', 'The same statement alone, the verifier given the identity key of Gamma among other identity keys: its signature is verified, and counts for nothing, Gamma not being trusted.', CV,
          [ s4g ], [ [ A ], [ Be ] ], { minConsensus: 2, otherIdentityKeys: [ G ] });

    chain('no-statement',               'refused',  'No key statement at all.', C,
          [], [ [ A ] ]);
    chain('none-trusted',               'refused',  'Against an identity key none of the statements names: the first reason is the one of the first statement.', C,
          [ s1, s2, s3 ], [ [ outsider ] ]);
    chain('anchor-quorum-2',            'refused',  'Against Alpha trusted alone, the verifier requiring two holders: no statement is signed by two holders it trusts.', C,
          [ s1, s2, s3 ], [ [ A ] ], { minConsensus: 2 });
    chain('trusted-as-two-holders',     'refused',  'The identity key of Alpha trusted as one of two holders: a key has one holder.', C,
          [ s1, s2, s3 ], [ [ A ], [ A ] ]);
    chain('out-of-order',               'refused',  'The third statement before the second: the third, in its place, was not yet signed when the one after it was, so it was not valid then.', C,
          [ s1, s3, s2 ], [ [ A ] ]);
    chain('not-by-the-quorum-before',   'refused',  'Gamma joins by a statement Alpha and Gamma signed, not Beta: one of the two holders before is no quorum of two.', C,
          [ s1, s2, statementOf({ keys: [ A, Be, G ], minConsensus: 2, signedAt: '2026-10-19T00:00:00.000Z', signers: [ A, G ] }) ], [ [ A ] ]);
    chain('not-by-its-own-quorum',      'refused',  'Beta joins by a statement Alpha signed alone: the quorum before, but not its own of two.', C,
          [ s1, statementOf({ keys: [ A, Be ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A ] }) ], [ [ A ] ]);
    chain('another-operator',           'refused',  'The second statement is one of another roaming network operator.', C,
          [ s1, statementOf({ keys: [ A, Be ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A, Be ], operatorId: 'DE*XYZ' }) ], [ [ A ] ]);
    chain('another-network',            'refused',  'The second statement is one of another roaming network.', C,
          [ s1, statementOf({ keys: [ A, Be ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A, Be ], networkId: 'rn2' }) ], [ [ A ] ]);
    // The same network and operator written in another case, decided on 2027-01-01: as the versions of a history compare them.
    const joining = (ids) => statementOf({ keys: [ A, Be ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A, Be ], ...ids });
    chain('network-case',               'accepted', 'The second statement names the roaming network RN1, the first rn1: the same, compared without case.', C,
          [ s1, joining({ networkId: 'RN1' }) ], [ [ A ] ], deviation('key-statement-chain-case'));
    chain('operator-case',              'accepted', 'The second statement names the roaming network operator de*rno, the first DE*RNO: the same, compared without case.', C,
          [ s1, joining({ operatorId: 'de*rno' }) ], [ [ A ] ], deviation('key-statement-chain-case'));
    chain('network-sharp-s',            'refused',  'The second statement names the roaming network RNSS, the first rnß: another one, as without case a character is one character, and ß is not SS.', C,
          [ statementOf({ keys: [ A ], minConsensus: 1, signedAt: '2026-10-17T00:00:00.000Z', signers: [ A ], networkId: 'rnß' }), joining({ networkId: 'RNSS' }) ], [ [ A ] ]);
    chain('operator-dash',              'refused',  'The second statement names the roaming network operator DE-RNO, the first DE*RNO: another one, as another separator is not another case.', C,
          [ s1, joining({ operatorId: 'DE-RNO' }) ], [ [ A ] ]);
    chain('last-expired',               'refused',  'A second after the last statement ended (validUntil).', C,
          [ s1, s2, s3 ], [ [ A ] ], { at: '2027-10-17T00:00:01.000Z' });
    chain('last-of-the-future',         'refused',  'A second before the last statement was signed.', C,
          [ s1, s2, s3 ], [ [ A ] ], { at: '2026-10-18T23:59:59.000Z' });
    chain('before-ended-in-between',    'accepted', 'The first statement ended long before the time checked, after the second replaced it: a statement but the last is valid when the one after it was signed, whatever became of it since.', C,
          [ statementOf({ keys: [ A ], minConsensus: 1, signedAt: '2026-10-17T00:00:00.000Z', validUntil: '2026-10-18T12:00:00.000Z', signers: [ A ] }), s2, s3 ], [ [ A ] ]);
    chain('signed-after-the-first-ended', 'refused', 'The first statement had ended when the second was signed: it is no trusted ground then, and the second is none for Alpha trusted alone.', C,
          [ statementOf({ keys: [ A ], minConsensus: 1, signedAt: '2026-10-17T00:00:00.000Z', validUntil: '2026-10-17T12:00:00.000Z', signers: [ A ] }), s2, s3 ], [ [ A ] ]);
    chain('signed-after-the-one-before-ended', 'refused', 'The second statement had ended when the third was signed: the third does not follow it while it was valid.', C,
          [ s1, statementOf({ keys: [ A, Be ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', validUntil: '2026-10-18T12:00:00.000Z', signers: [ A, Be ] }), s3 ], [ [ A ] ]);
    chain('signature',                  'refused',  'The signature of Beta on the second statement replaced by the one of Alpha.', C,
          [ s1, { ...s2, signatures: [ s2.signatures[0], { ...s2.signatures[1], value: s2.signatures[0].value } ] }, s3 ], [ [ A ] ]);
    chain('content-changed',            'refused',  'The third statement names a quorum of 1, as none of its signers signed it.', C,
          [ s1, s2, { ...s3, minConsensus: 1 } ], [ [ A ] ]);

    // A holder of two identity keys is one holder: it can not name one of them as another holder to make a quorum.
    {
        const first  = statementOf({ keys: [ A, A2 ], minConsensus: 1, signedAt: '2026-10-17T00:00:00.000Z', signers: [ A ] });
        const split  = statementOf({ keys: [ A, namedAs(A2, 'Beta') ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A, A2 ] });
        const joined = statementOf({ keys: [ A, A2, Be ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A2, Be ] });
        chain('two-keys-of-one-holder',  'accepted', 'Alpha holds two identity keys, Beta joins by a statement the second key of Alpha and Beta signed: either key of the one holder before decides, and two holders are the quorum after.', `${C}; csharp-review 1`,
              [ first, joined ], [ [ A, A2 ] ]);
        chain('holder-split-in-two',     'refused',  'Alpha holds two identity keys and names the second as one of Beta in a statement of a quorum of two, signed with both: the statement before names both as keys of one holder, the statement names their holders otherwise.', `${C}; csharp-review 1`,
              [ first, split ], [ [ A, A2 ] ]);
    }

    // Gamma joins with an identity key of another of the 24 algorithms of section 4, signing its statement with it: RSA
    // (RSASSA-PKCS1-v1_5 and RSASSA-PSS, a salt of zero bytes as long as the hash, as WWCP_POI3 signs deterministically)
    // and the composite ML-DSA-44-Ed25519 of RFC 10073. node:crypto verifies each first (crypto.mjs); a signature of
    // an RSA key of 1024 bits, a PSS signature of another salt length and a composite one of which a component does not
    // verify are refused.
    {
        const SA = `${B('4')}; ${C}`;
        const joining = (keyOfGamma, { signer = keyOfGamma } = {}) => {
            const first  = statementOf({ keys: [ A ],             minConsensus: 1, signedAt: '2026-10-17T00:00:00.000Z', signers: [ A ] });
            const joined = statementOf({ keys: [ A, keyOfGamma ], minConsensus: 2, signedAt: '2026-10-18T00:00:00.000Z', signers: [ A, signer ] });
            return [ first, joined ];
        };
        const gammaOf = (algorithm, more = {}) => keyOf(algorithm, seedOf(`Gamma, identity, ${algorithm}${more.bits === undefined ? '' : `, ${more.bits} bits`}`, algorithm === 'ML-DSA-44-Ed25519' ? 64 : 32),
                                                         { holder: 'Gamma', ...more });

        for (const algorithm of [ 'RS256', 'PS256', 'PS512', 'ML-DSA-44-Ed25519' ])
            chain(`algorithm-${algorithm}`, 'accepted', `Gamma joins with an identity key of ${algorithm}${algorithm.startsWith('ML-DSA') ? ', the composite MLDSA44-Ed25519-SHA512 of RFC 10073' : ', an RSA key of 2048 bits'}, and signs the statement naming it with that key, next to Alpha.`, SA,
                  joining(gammaOf(algorithm)), [ [ A ] ]);

        const FOLLOWS = 'The key statement 2 of 2 does not follow the one before: ';
        chain('algorithm-RS256-1024-bits', 'refused', 'Gamma joins with an RSA identity key of 1024 bits and signs with it (RS256): an RSA key is at least 2048 bits wide.', `${SA}; RFC 8230, 6.1`,
              joining(gammaOf('RS256', { bits: 1024 })), [ [ A ] ],
              { reasons: { [CSHARP]:     `${FOLLOWS}The COSE algorithm 'RS256' needs an RSA key of at least 2048 bits [RFC 8230, Section 6.1], but the given key has 1024 bits!`,
                           [TYPESCRIPT]: `${FOLLOWS}The signature is invalid: An RSA key must have a modulus of at least 2048 bits [RFC 8230, Section 6.1], but this one has 1024 bits!` } });

        const pss = gammaOf('PS256');
        chain('algorithm-PS256-salt-20', 'refused', 'Gamma signs with its PS256 key, with a salt of 20 bytes, not of 32 as the hash: a verifier refuses another salt length.', SA,
              joining(pss, { signer: { ...pss, sign: (input) => pss.pair.signPss(input, 20) } }), [ [ A ] ], { reason: `${FOLLOWS}The signature is invalid!` });

        const composite = gammaOf('ML-DSA-44-Ed25519');
        // The ML-DSA-44 signature of the input as the composite key signs it (held, so deterministic), the Ed25519 one of another input.
        const halfOf = (input) => Buffer.concat([ Buffer.from(composite.sign(input), 'base64').subarray(0, 2420), composite.pair.parts(`${input} `)[1] ]).toString('base64');
        chain('algorithm-ML-DSA-44-Ed25519-Ed25519-invalid', 'refused', 'Gamma signs with its ML-DSA-44-Ed25519 key, the ML-DSA-44 component valid, the Ed25519 one of another input: a composite signature is valid only where both components are.', `${SA}; RFC 10073, 3.3`,
              joining(composite, { signer: { ...composite, sign: halfOf } }), [ [ A ] ], { reason: `${FOLLOWS}The signature is invalid!` });

        for (const algorithm of [ 'PS384', 'RS384', 'RS512' ])
            chain(`algorithm-${algorithm}`, 'accepted', `Gamma joins with an identity key of ${algorithm}, an RSA key of 2048 bits, and signs the statement naming it with that key, next to Alpha.`, SA,
                  joining(gammaOf(algorithm)), [ [ A ] ]);

        // The ML-DSA-44 signature of the input as the composite key signs it (held, so deterministic), one of its bytes
        // changed; the Ed25519 one of the input.
        const mldsaBroken = (input) => { const value = Buffer.from(composite.sign(input), 'base64'); value[100] ^= 0x01; return value.toString('base64'); };
        chain('algorithm-ML-DSA-44-Ed25519-ML-DSA-44-invalid', 'refused', 'Gamma signs with its ML-DSA-44-Ed25519 key, the Ed25519 component valid, one byte of the ML-DSA-44 one changed: a composite signature is valid only where both components are.', `${SA}; RFC 10073, 3.3`,
              joining(composite, { signer: { ...composite, sign: mldsaBroken } }), [ [ A ] ], { reason: `${FOLLOWS}The signature is invalid!` });

        // An Ed25519 key, its signature naming RS256: the algorithm of a signature is one its key can verify.
        const gammaEd25519 = gammaOf('Ed25519');
        chain('algorithm-RS256-of-an-Ed25519-key', 'refused', 'Gamma joins with an Ed25519 identity key and signs with it, its signature naming the algorithm RS256: an Ed25519 key verifies no RSA signature.', SA,
              joining(gammaEd25519, { signer: { ...gammaEd25519, algorithm: 'RS256' } }), [ [ A ] ],
              { reasons: { [CSHARP]:     `${FOLLOWS}The COSE algorithm 'RS256' needs an RSA key, but was given a public OKP key of Ed25519!`,
                           [TYPESCRIPT]: `${FOLLOWS}The algorithm 'RS256' needs an RSA key with n and e!` } });
    }

    // A single statement in a proof: the same rule, 8.6, Verification.
    vector('statement-signer-not-named', 'accepted', 'The key statement carries, next to the signatures of Alpha and Beta, one of an identity key neither it nor the operator names: passed over, it counts for nothing.', `${B('8.6, Embedding and Verification')}; WWCP_POI 5219653`,
           { proof: proofOf({ network: networkOf(rnoOf({ statement: keyStatement({ signers: [ alphaIdentity, betaIdentity, gammaIdentity ] }), certificates })) }) });


    // ---- Offer proofs of an EVSE, optionally including an e-mobility provider (8.4 and 14.7) --------------------------
    //
    // A proof/v1 document over effectiveTree proving all covering and applicable charging tariff offers of the EVSE's
    // operator and of an optional requested e-mobility provider, their precedence, and the absence of withheld offers
    // or dangling weak group references. Every proof below is pruned from a full effective network, verified here to
    // hash to the exact effectiveTree Merkle root of that full network before Alpha and Beta attest it.

    quoted(SPEC, '### 14.7 Charging tariff offer verification', 'section 14.7 of SPECIFICATION.md');
    quoted(SPEC, 'GET ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/offerProof', 'the offerProof endpoint in SPECIFICATION.md');
    quoted('libs/WWCP_POI/WWCP_POI3/Verifier/VerifiedChargingTariffOffers.cs', 'public sealed class VerifiedChargingTariffOffers', 'VerifiedChargingTariffOffers in WWCP_POI3');
    quoted('libs/WWCP_POI.TS/src/verifier/offers.ts', 'export function verifyChargingTariffOffers(', 'verifyChargingTariffOffers in WWCP_POI.TS');

    const sha256Fn = hashOf('sha256');

    /** RFC 9162 section 2.1.3 audit path PATH(index, leaves) of pre-encoded leaf byte buffers. */
    function auditPathOf(leaves, index) {
        if (leaves.length <= 1)
            return [];
        let k = 1;
        while (k * 2 < leaves.length)
            k *= 2;
        return index < k
            ? [ ...auditPathOf(leaves.slice(0, k), index), mth(sha256Fn, leaves.slice(k)).toString('hex') ]
            : [ ...auditPathOf(leaves.slice(k), index - k), mth(sha256Fn, leaves.slice(0, k)).toString('hex') ];
    }

    /** RFC 9162 section 2.1.3.2 root from leaf bytes, index, size and hex audit path. */
    function inclusionRootOf(leaf, index, size, path) {
        let fn = index, sn = size - 1, r = sha256Fn(Buffer.concat([ Buffer.of(0), leaf ]));
        for (const p of path.map(hex => Buffer.from(hex, 'hex'))) {
            if (sn === 0)
                return undefined;
            if ((fn & 1) === 1 || fn === sn) {
                r = sha256Fn(Buffer.concat([ Buffer.of(1), p, r ]));
                while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
            }
            else
                r = sha256Fn(Buffer.concat([ Buffer.of(1), r, p ]));
            fn >>= 1; sn >>= 1;
        }
        return sn === 0 ? r.toString('hex') : undefined;
    }

    /** General proof root (8.2, 8.4) for arbitrary complete, pruned or partial child arrays. */
    function generalProofRootOf(roamingNetwork) {
        const skeleton = (entity, parent) => {
            const result = { ...entity };
            for (const array of childArrays()[parent] ?? []) {
                const children = entity[array];
                if (children === undefined || (!Array.isArray(children) && children['@leaves'] === undefined))
                    continue;
                if (Array.isArray(children)) {
                    result[array] = { '@merkleRoot': mth(sha256Fn, children.map(child => utf8(canonical(skeleton(child, CHILD_PARENTS[array]))))).toString('hex'), '@size': children.length };
                    continue;
                }
                const size  = numberOf(children['@size']);
                const roots = new Set(children['@leaves'].map(leaf => inclusionRootOf(utf8(canonical(skeleton(leaf['@entity'], CHILD_PARENTS[array]))), numberOf(leaf['@index']), size, leaf['@auditPath'])));
                if (roots.size !== 1 || roots.has(undefined))
                    return undefined;
                result[array] = { '@merkleRoot': [ ...roots ][0], '@size': size };
            }
            return result;
        };
        return mth(sha256Fn, [ utf8(canonical(skeleton(roamingNetwork, 'roaming network'))) ]).toString('hex');
    }

    /** Full skeleton of a complete entity in effectiveTree. */
    function fullSkeletonOf(entity, parent) {
        const result = { ...entity };
        for (const array of childArrays()[parent] ?? [])
            if (Array.isArray(entity[array]))
                result[array] = { '@merkleRoot': mth(sha256Fn, entity[array].map(child => utf8(canonical(fullSkeletonOf(child, CHILD_PARENTS[array]))))).toString('hex'),
                                  '@size':       entity[array].length };
        return result;
    }

    /**
     * Prunes a complete effective entity according to `plan`:
     * for each child array `k`, `plan[k]` is `'complete'`, `'pruned'` (default when omitted), `{ all: { [id]: subPlan } }`,
     * complete with these children not pruned, or `{ ids: [...], children?: { [id]: subPlan } }`.
     */
    function pruneEntity(entity, parent, plan = {}) {
        const result = { ...entity };
        for (const array of childArrays()[parent] ?? []) {
            const items = entity[array];
            if (!Array.isArray(items))
                continue;
            const childKind = CHILD_PARENTS[array];
            const leafBytes = items.map(item => utf8(canonical(fullSkeletonOf(item, childKind))));
            const mode      = plan[array] ?? 'pruned';
            if (mode === 'complete')
                result[array] = items.map(item => pruneEntity(item, childKind, {}));
            else if (mode.all !== undefined)
                result[array] = items.map(item => pruneEntity(item, childKind, mode.all[item['@id']] ?? {}));
            else if (mode === 'pruned')
                result[array] = { '@merkleRoot': mth(sha256Fn, leafBytes).toString('hex'), '@size': items.length };
            else {
                const wantedIds = new Set(mode.ids);
                const leaves    = [];
                items.forEach((item, index) => {
                    if (wantedIds.has(item['@id']))
                        leaves.push({ '@index': index, '@auditPath': auditPathOf(leafBytes, index), '@entity': pruneEntity(item, childKind, mode.children?.[item['@id']] ?? {}) });
                });
                if (leaves.length !== wantedIds.size)
                    fail(`pruneEntity(${parent}.${array}): wanted ${[ ...wantedIds ].join(', ')}, found ${leaves.map(l => l['@entity']['@id']).join(', ')}`);
                result[array] = { '@size': items.length, '@leaves': leaves };
            }
        }
        return result;
    }

    const TS_META = { created: '2026-01-01T00:00:00.000Z', lastChange: '2026-01-01T00:00:00.000Z' };
    const tariffEntity = (id, price = '0.49') => ({
        '@id': id, currency: 'EUR',
        elements: [ { priceComponents: [ { type: 'ENERGY', price: { [RAW]: price }, stepSize: 1 } ] } ],
        ...TS_META,
    });
    const offerEntity = (id, percent, more = {}) => ({
        '@id': id, name: { en: id }, discount: { percent }, ...more, ...TS_META,
    });
    const evseWithTariff = { ...evse, chargingTariffIds: [ 'DE*GEF*T1' ] };
    const evseOther      = { '@id': 'DE*GEF*E2*1', maxPower: 11000, ...TS_META };

    const makeGefOperator = ({ timeZone = 'Europe/Berlin', evseNode = evseWithTariff, offers, evseGroups, stationGroups, poolGroups, tariffs = [ tariffEntity('DE*GEF*T1', '0.49'), tariffEntity('DE*GEF*T2', '0.59') ] } = {}) => ({
        '@id': 'DE*GEF', name: { en: "Charging Station Operator 'DE*GEF'" },
        ...(tariffs       === undefined || tariffs.length       === 0 ? {} : { chargingTariffs:       tariffs }),
        ...(evseGroups    === undefined || evseGroups.length    === 0 ? {} : { EVSEGroups:            evseGroups }),
        ...(stationGroups === undefined || stationGroups.length === 0 ? {} : { chargingStationGroups: stationGroups }),
        ...(poolGroups    === undefined || poolGroups.length    === 0 ? {} : { chargingPoolGroups:    poolGroups }),
        ...(offers        === undefined || offers.length        === 0 ? {} : { chargingTariffOffers:  offers }),
        chargingPools: [
            { '@id': 'DE*GEF*P1', ...(timeZone === null || timeZone === undefined ? {} : { timeZone }), ...TS_META,
              chargingStations: [
                  { '@id': 'DE*GEF*S1', ...TS_META, EVSEs: [ evseNode ] },
                  { '@id': 'DE*GEF*S2', ...TS_META, EVSEs: [ evseOther ] },
              ] },
        ],
        ...TS_META,
    });

    const makeIonOperator = () => ({
        '@id': 'DE*ION', name: { en: 'Ionity' },
        chargingPoolGroups: [ { '@id': 'DE*ION*PG1', name: { en: 'Highway' }, chargingPoolIds: [ 'DE*ION*P1' ], ...TS_META } ],
        chargingPools: [ { '@id': 'DE*ION*P1', ...TS_META, chargingStations: [ { '@id': 'DE*ION*S1', ...TS_META, EVSEs: [ { '@id': 'DE*ION*E1*1', maxPower: 350000, ...TS_META } ] } ] } ],
        ...TS_META,
    });

    const makeFullOfferNetwork = ({ operators, providers = [] }) => ({
        '@context': CONTEXT + 'v1', '@id': 'rn1', name: { en: 'Example' }, ...TS_META,
        operator: rnoOf({ certificates }),
        chargingStationOperators: operators,
        ...(providers.length === 0 ? {} : { eMobilityProviders: providers }),
    });

    const buildAttestedOfferProof = (fullNetwork, plan, label) => {
        const expectedRoot = effectiveTreeOf(fullNetwork, 'sha256');
        const prunedNet    = pruneEntity(fullNetwork, 'roaming network', plan);
        const actualRoot   = generalProofRootOf(prunedNet);
        anchor(`offer proof root (${label})`, actualRoot, expectedRoot);
        return {
            text: proofText(prunedNet, [ attestation(alphaSigning, expectedRoot), attestation(betaSigning, expectedRoot) ]),
            root: expectedRoot,
        };
    };

    const baseGefEvseGroups = [
        { '@id': 'DE*GEF*EG1', name: { en: 'Target EVSEs' }, EVSEIds: [ 'DE*GEF*E1*1' ], ...TS_META },
        { '@id': 'DE*GEF*EG2', name: { en: 'Other EVSEs' },  EVSEIds: [ 'DE*GEF*E2*1' ], ...TS_META },
    ];
    const baseGefStationGroups = [
        { '@id': 'DE*GEF*SG_OTHER', name: { en: 'Other Stations' }, chargingStationIds: [ 'DE*GEF*S2' ], ...TS_META },
    ];
    const baseGefPoolGroups = [
        { '@id': 'DE*GEF*PG1', name: { en: 'Pool 1' }, chargingPoolIds: [ 'DE*GEF*P1' ], ...TS_META },
    ];
    // At 2026-10-17T18:05:00.000Z: Saturday 20:05 in Europe/Berlin (CEST, UTC+2), Saturday 18:05 in UTC.
    const baseGefOffers = [
        offerEntity('gef-evening', 15, {
            EVSEGroupIds: [ 'DE*GEF*EG1' ],
            notBefore:    '2026-10-01T00:00:00.000Z',
            openingTimes: { '24/7': false, regularOpenings: [ { saturday: [ { begin: '20:00', end: '23:59' } ] } ] },
        }),
        offerEntity('gef-other-evse', 25, { EVSEGroupIds: [ 'DE*GEF*EG2' ] }),
        offerEntity('gef-summer-2026', 30, {
            EVSEGroupIds: [ 'DE*GEF*EG1' ],
            notBefore:    '2026-06-01T00:00:00.000Z',
            notAfter:     '2026-09-01T00:00:00.000Z',
        }),
    ];

    const stationPlan = { ids: [ 'DE*GEF*S1' ], children: { 'DE*GEF*S1': { EVSEs: 'complete' } } };
    const poolPlan    = { ids: [ 'DE*GEF*P1' ], children: { 'DE*GEF*P1': { chargingStations: stationPlan } } };
    const baseGefPlan = (overrides = {}) => ({
        chargingPools:        poolPlan,
        chargingTariffs:      { ids: [ 'DE*GEF*T1' ] },
        EVSEGroups:           { ids: [ 'DE*GEF*EG1', 'DE*GEF*EG2' ] },
        chargingTariffOffers: 'complete',
        ...overrides,
    });

    const offerProofs = [];
    const OB = `${SPEC}, 8.4 and 14.7; WWCP_POI3 VerifiedChargingTariffOffers.TryVerify; WWCP_POI.TS verifyChargingTariffOffers`;

    const acceptOffer = (id, description, proof, { evseId = 'DE*GEF*E1*1', eMobilityProviderId, at = '2026-10-17T18:05:00.000Z', result }) =>
        offerProofs.push({
            id: `offer-${id}`, description, basis: OB, expected: 'accepted',
            trustAnchor: trustAnchor(), at, evseId,
            ...(eMobilityProviderId === undefined ? {} : { eMobilityProviderId }),
            root: `effectiveTree:sha256:hex:${proof.root}`,
            proof: proof.text,
            result,
        });

    /** `reason` alone, or what else a refusal carries with it; `controlQuery`, where its control is asked for something else. */
    const refuseOffer = (id, description, proof, control, reason, { evseId = 'DE*GEF*E1*1', eMobilityProviderId, at = '2026-10-17T18:05:00.000Z' } = {}) =>
        offerProofs.push({
            id: `offer-${id}`, description, basis: OB, expected: 'refused', ...(typeof reason === 'string' ? { reason } : reason),
            trustAnchor: trustAnchor(), at, evseId,
            ...(eMobilityProviderId === undefined ? {} : { eMobilityProviderId }),
            root: `effectiveTree:sha256:hex:${proof.root}`,
            proof: proof.text,
            control: control.text,
        });

    // 1. Operator-only offers in Europe/Berlin (Saturday 20:05 CEST) vs 2. UTC default (Saturday 18:05 UTC).
    const berlinNetwork = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: 'Europe/Berlin', offers: baseGefOffers, evseGroups: baseGefEvseGroups, stationGroups: baseGefStationGroups, poolGroups: baseGefPoolGroups }), makeIonOperator() ],
    });
    const berlinControl = buildAttestedOfferProof(berlinNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
    }, 'berlin-control');

    acceptOffer('operator-berlin-evening',
                'Operator-only offer proof at 18:05 UTC (Saturday 20:05 in Europe/Berlin): gef-evening (Saturday 20:00-23:59) covers and applies, gef-summer-2026 covers but ended, gef-other-evse covers DE*GEF*E2*1 only.',
                berlinControl,
                { result: {
                    timeZone:                 'Europe/Berlin',
                    regularTariffIds:         [ 'DE*GEF*T1' ],
                    providerPresent:          false,
                    operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                    operatorApplicableOfferIds: [ 'gef-evening' ],
                    providerCoveringOfferIds:   [],
                    applicableOfferIds:         [ 'gef-evening' ],
                } });

    const utcNetwork = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: null, offers: baseGefOffers, evseGroups: baseGefEvseGroups }), makeIonOperator() ],
    });
    const utcProof = buildAttestedOfferProof(utcNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
    }, 'utc-default');

    acceptOffer('operator-utc-default',
                'Without a pool timeZone, opening times evaluate in UTC (Saturday 18:05 UTC): gef-evening (Saturday 20:00-23:59) still covers DE*GEF*E1*1, but does not apply yet.',
                utcProof,
                { result: {
                    regularTariffIds:         [ 'DE*GEF*T1' ],
                    providerPresent:          false,
                    operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                    operatorApplicableOfferIds: [],
                    providerCoveringOfferIds:   [],
                    applicableOfferIds:         [],
                } });

    // 3. Operator + requested provider (DE*GDF matching DE-GDF) with provider pool group & CSO station group.
    const gdfBaseProvider = {
        '@id': 'DE-GDF', name: { en: 'Green Driving' },
        chargingPoolGroups: [
            { '@id': 'DE*GDF*PG_FAV',   name: { en: 'Favourites' }, chargingPoolIds: [ 'DE*GEF*P1' ], ...TS_META },
            { '@id': 'DE*GDF*PG_OTHER', name: { en: 'Other' },      chargingPoolIds: [ 'DE*ION*P1' ], ...TS_META },
        ],
        chargingTariffOffers: [
            offerEntity('gdf-fav-10', 10, { chargingPoolGroupIds: [ 'DE*GDF*PG_FAV' ] }),
            offerEntity('gdf-other-s2', 20, { chargingStationGroupIds: [ 'DE*GEF*SG_OTHER' ] }),
        ],
        ...TS_META,
    };
    const threeProviders = (gdf) => [
        { '@id': 'DE-ABC', name: { en: 'Alpha Mobility' }, ...TS_META },
        gdf,
        { '@id': 'DEZZZ',  name: { en: 'Zeta Mobility' },  ...TS_META },
        { '@id': 'NL-TNM', name: { en: 'NewMotion' },      ...TS_META },
    ];
    const providerNetwork = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: 'Europe/Berlin', offers: baseGefOffers, evseGroups: baseGefEvseGroups, stationGroups: baseGefStationGroups, poolGroups: baseGefPoolGroups }), makeIonOperator() ],
        providers: threeProviders(gdfBaseProvider),
    });
    const providerControl = buildAttestedOfferProof(providerNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan({ chargingStationGroups: { ids: [ 'DE*GEF*SG_OTHER' ] } }) } },
        eMobilityProviders:       { ids: [ 'DE-GDF' ], children: { 'DE-GDF': { chargingPoolGroups: { ids: [ 'DE*GDF*PG_FAV' ] }, chargingTariffOffers: 'complete' } } },
    }, 'provider-control');

    acceptOffer('provider-own-and-cso-groups',
                'Requested provider DE*GDF (written DE-GDF in the network) with an offer on its own pool group DE*GDF*PG_FAV and a non-covering offer on the operator station group DE*GEF*SG_OTHER.',
                providerControl,
                { eMobilityProviderId: 'DE*GDF',
                  result: {
                      timeZone:                   'Europe/Berlin',
                      regularTariffIds:           [ 'DE*GEF*T1' ],
                      providerPresent:            true,
                      operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                      operatorApplicableOfferIds: [ 'gef-evening' ],
                      providerCoveringOfferIds:   [ 'gdf-fav-10' ],
                      providerApplicableOfferId:  'gdf-fav-10',
                      applicableOfferIds:         [ 'gef-evening', 'gdf-fav-10' ],
                  } });

    // 4 & 5. Overlapping provider offers resolved by Precedes: later notBefore, then ordinally lower @id.
    const precedenceNotBeforeNet = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: 'Europe/Berlin', offers: baseGefOffers, evseGroups: baseGefEvseGroups }) ],
        providers: threeProviders({
            '@id': 'DE-GDF', name: { en: 'Green Driving' },
            chargingTariffOffers: [
                offerEntity('gdf-base',  10, { chargingStationOperatorIds: [ 'DE*GEF' ], notBefore: '2026-10-01T00:00:00.000Z' }),
                offerEntity('gdf-flash', 25, { chargingStationOperatorIds: [ 'DE*GEF' ], notBefore: '2026-10-15T00:00:00.000Z' }),
            ],
            ...TS_META,
        }),
    });
    const precedenceNotBeforeProof = buildAttestedOfferProof(precedenceNotBeforeNet, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
        eMobilityProviders:       { ids: [ 'DE-GDF' ], children: { 'DE-GDF': { chargingTariffOffers: 'complete' } } },
    }, 'provider-precedence-not-before');

    acceptOffer('provider-precedence-not-before',
                'Two applicable provider offers cover DE*GEF*E1*1: gdf-flash (notBefore Oct 15) precedes gdf-base (notBefore Oct 1).',
                precedenceNotBeforeProof,
                { eMobilityProviderId: 'DE-GDF',
                  result: {
                      timeZone:                   'Europe/Berlin',
                      regularTariffIds:           [ 'DE*GEF*T1' ],
                      providerPresent:            true,
                      operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                      operatorApplicableOfferIds: [ 'gef-evening' ],
                      providerCoveringOfferIds:   [ 'gdf-base', 'gdf-flash' ],
                      providerApplicableOfferId:  'gdf-flash',
                      applicableOfferIds:         [ 'gef-evening', 'gdf-flash' ],
                  } });

    const precedenceTieNet = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: 'Europe/Berlin', offers: baseGefOffers, evseGroups: baseGefEvseGroups }) ],
        providers: threeProviders({
            '@id': 'DE-GDF', name: { en: 'Green Driving' },
            chargingTariffOffers: [
                offerEntity('gdf-alpha', 12, { chargingStationOperatorIds: [ 'DE*GEF' ], notBefore: '2026-10-10T00:00:00.000Z' }),
                offerEntity('gdf-beta',  18, { chargingStationOperatorIds: [ 'DE*GEF' ], notBefore: '2026-10-10T00:00:00.000Z' }),
            ],
            ...TS_META,
        }),
    });
    const precedenceTieProof = buildAttestedOfferProof(precedenceTieNet, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
        eMobilityProviders:       { ids: [ 'DE-GDF' ], children: { 'DE-GDF': { chargingTariffOffers: 'complete' } } },
    }, 'provider-precedence-tiebreak');

    acceptOffer('provider-precedence-id-tiebreak',
                'Two applicable provider offers with identical notBefore: gdf-alpha precedes gdf-beta by ordinally lower @id.',
                precedenceTieProof,
                { eMobilityProviderId: 'DE-GDF',
                  result: {
                      timeZone:                   'Europe/Berlin',
                      regularTariffIds:           [ 'DE*GEF*T1' ],
                      providerPresent:            true,
                      operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                      operatorApplicableOfferIds: [ 'gef-evening' ],
                      providerCoveringOfferIds:   [ 'gdf-alpha', 'gdf-beta' ],
                      providerApplicableOfferId:  'gdf-alpha',
                      applicableOfferIds:         [ 'gef-evening', 'gdf-alpha' ],
                  } });

    // 6. Weak provider group references: dangling CSO group, dangling own group, dangling absent-EMP group (DE*FFE), and foreign CSO group (DE*ION*PG1).
    const weakGroupsNet = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: 'Europe/Berlin', offers: baseGefOffers, evseGroups: baseGefEvseGroups, poolGroups: baseGefPoolGroups }), makeIonOperator() ],
        providers: threeProviders({
            '@id': 'DE-GDF', name: { en: 'Green Driving' },
            chargingTariffOffers: [
                offerEntity('gdf-dangling', 20, { chargingPoolGroupIds: [ 'DE*FFE*PG_GONE', 'DE*GDF*PG_GONE', 'DE*GEF*PG_GONE', 'DE*ION*PG1' ] }),
                offerEntity('gdf-live',      8, { chargingPoolGroupIds: [ 'DE*GEF*PG1' ] }),
            ],
            ...TS_META,
        }),
    });
    const weakGroupsControl = buildAttestedOfferProof(weakGroupsNet, {
        chargingStationOperators: {
            ids: [ 'DE*GEF', 'DE*ION' ],
            children: {
                'DE*GEF': baseGefPlan({ chargingPoolGroups: 'complete' }),
                'DE*ION': { chargingPoolGroups: { ids: [ 'DE*ION*PG1' ] } },
            },
        },
        eMobilityProviders: {
            ids: [ 'DE-ABC', 'DE-GDF', 'DEZZZ' ],
            children: { 'DE-GDF': { chargingTariffOffers: 'complete' } },
        },
    }, 'provider-weak-groups');

    acceptOffer('provider-dangling-weak-groups',
                'Weak group references of a provider: DE*GEF*PG_GONE proven absent by complete CSO pool groups, DE*GDF*PG_GONE by absent EMP pool groups, DE*FFE*PG_GONE by partial neighbor leaves DE-ABC (0), DE-GDF (1) and DEZZZ (2) bounding DE*FFE, DE-FFE and DEFFE (while NL-TNM stays pruned), and DE*ION*PG1 given as a partial leaf.',
                weakGroupsControl,
                { eMobilityProviderId: 'DE-GDF',
                  result: {
                      timeZone:                   'Europe/Berlin',
                      regularTariffIds:           [ 'DE*GEF*T1' ],
                      providerPresent:            true,
                      operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                      operatorApplicableOfferIds: [ 'gef-evening' ],
                      providerCoveringOfferIds:   [ 'gdf-live' ],
                      providerApplicableOfferId:  'gdf-live',
                      applicableOfferIds:         [ 'gef-evening', 'gdf-live' ],
                  } });

    // 7 & 8. Requested provider proven absent: via bounding neighbor leaves (DE-ABC, DE-GDF, DEZZZ of 4), and when eMobilityProviders is absent.
    const absentBoundedProof = buildAttestedOfferProof(providerNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
        eMobilityProviders:       { ids: [ 'DE-ABC', 'DE-GDF', 'DEZZZ' ] },
    }, 'provider-absent-bounded');

    acceptOffer('provider-absent-bounded',
                'Requested provider DE-FFE is absent in a network of 4 providers, proven by partial neighbor leaves DE-ABC (0), DE-GDF (1) and DEZZZ (2) bounding DE*FFE, DE-FFE and DEFFE while NL-TNM (3) stays pruned.',
                absentBoundedProof,
                { eMobilityProviderId: 'DE-FFE',
                  result: {
                      timeZone:                   'Europe/Berlin',
                      regularTariffIds:           [ 'DE*GEF*T1' ],
                      providerPresent:            false,
                      operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                      operatorApplicableOfferIds: [ 'gef-evening' ],
                      providerCoveringOfferIds:   [],
                      applicableOfferIds:         [ 'gef-evening' ],
                  } });

    acceptOffer('provider-absent-empty',
                'Requested provider DE-GDF is proven absent when the roaming network has no eMobilityProviders at all.',
                berlinControl,
                { eMobilityProviderId: 'DE-GDF',
                  result: {
                      timeZone:                   'Europe/Berlin',
                      regularTariffIds:           [ 'DE*GEF*T1' ],
                      providerPresent:            false,
                      operatorCoveringOfferIds:   [ 'gef-evening', 'gef-summer-2026' ],
                      operatorApplicableOfferIds: [ 'gef-evening' ],
                      providerCoveringOfferIds:   [],
                      applicableOfferIds:         [ 'gef-evening' ],
                  } });

    // 9–17. Refusals, each paired with a valid control proof.
    const operatorOffersPrunedProof = buildAttestedOfferProof(berlinNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan({ chargingTariffOffers: 'pruned' }) } },
    }, 'refused-operator-offers-pruned');
    refuseOffer('refused-operator-offers-pruned',
                'DE*GEF.chargingTariffOffers is pruned to its Merkle root instead of given completely: a server could otherwise withhold higher-precedence or overlapping operator offers.',
                operatorOffersPrunedProof, berlinControl,
                "The proof does not give the charging tariff offers of the operator 'DE*GEF' completely!");

    const providerOffersPartialProof = buildAttestedOfferProof(providerNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan({ chargingStationGroups: { ids: [ 'DE*GEF*SG_OTHER' ] } }) } },
        eMobilityProviders:       { ids: [ 'DE-GDF' ], children: { 'DE-GDF': { chargingPoolGroups: { ids: [ 'DE*GDF*PG_FAV' ] }, chargingTariffOffers: { ids: [ 'gdf-fav-10' ] } } } },
    }, 'refused-provider-offers-partial');
    refuseOffer('refused-provider-offers-partial',
                'DE-GDF.chargingTariffOffers is partial instead of complete: a server could otherwise withhold a higher-precedence provider offer.',
                providerOffersPartialProof, providerControl,
                "The proof does not give the charging tariff offers of the e-mobility provider 'DE-GDF' completely!",
                { eMobilityProviderId: 'DE*GDF' });

    const missingOperatorGroupProof = buildAttestedOfferProof(berlinNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan({ EVSEGroups: { ids: [ 'DE*GEF*EG2' ] } }) } },
    }, 'refused-missing-operator-group');
    refuseOffer('refused-missing-operator-group',
                'Operator offer gef-evening names DE*GEF*EG1, which is pruned from DE*GEF.EVSEGroups: strong operator group references must be given in the proof.',
                missingOperatorGroupProof, berlinControl,
                "The EVSE group 'DE*GEF*EG1' of the charging tariff offer 'gef-evening' is not given by the proof!");

    const danglingGroupPrunedProof = buildAttestedOfferProof(weakGroupsNet, {
        chargingStationOperators: {
            ids: [ 'DE*GEF', 'DE*ION' ],
            children: {
                'DE*GEF': baseGefPlan({ chargingPoolGroups: 'pruned' }),
                'DE*ION': { chargingPoolGroups: { ids: [ 'DE*ION*PG1' ] } },
            },
        },
        eMobilityProviders: {
            ids: [ 'DE-ABC', 'DE-GDF', 'DEZZZ' ],
            children: { 'DE-GDF': { chargingTariffOffers: 'complete' } },
        },
    }, 'refused-dangling-group-pruned');
    refuseOffer('refused-dangling-group-pruned',
                'Provider offer gdf-dangling names DE*GEF*PG_GONE while DE*GEF.chargingPoolGroups is pruned instead of complete: the proof neither gives the group nor proves its absence.',
                danglingGroupPrunedProof, weakGroupsControl,
                "The proof neither gives the charging pool group 'DE*GEF*PG_GONE' of the charging tariff offer 'gdf-dangling' nor proves its absence!",
                { eMobilityProviderId: 'DE-GDF' });

    const unboundedProviderProof = buildAttestedOfferProof(providerNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
        eMobilityProviders:       { ids: [ 'DE-ABC', 'DE-GDF' ] },
    }, 'refused-provider-absence-unbounded');
    refuseOffer('refused-provider-absence-unbounded',
                'Requested provider DE-FFE is omitted while eMobilityProviders (size 4) reveals DE-ABC (0) and DE-GDF (1) without DEZZZ (2): DE*FFE and DE-FFE are bounded, but the third spelling DEFFE is not!',
                unboundedProviderProof, absentBoundedProof,
                "The proof neither gives the e-mobility provider 'DE-FFE' nor proves its absence!",
                { eMobilityProviderId: 'DE-FFE' });

    const missingRegularTariffProof = buildAttestedOfferProof(berlinNetwork, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan({ chargingTariffs: 'pruned' }) } },
    }, 'refused-missing-regular-tariff');
    refuseOffer('refused-missing-regular-tariff',
                'EVSE DE*GEF*E1*1 names chargingTariffIds [ "DE*GEF*T1" ], while DE*GEF.chargingTariffs is pruned.',
                missingRegularTariffProof, berlinControl,
                "The charging tariff 'DE*GEF*T1' of the EVSE 'DE*GEF*E1*1' is not given by the proof!");

    const invalidZoneNet = makeFullOfferNetwork({
        operators: [ makeGefOperator({ timeZone: 'Mars/Olympus', offers: baseGefOffers, evseGroups: baseGefEvseGroups }) ],
    });
    const invalidZoneProof = buildAttestedOfferProof(invalidZoneNet, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
    }, 'refused-invalid-pool-timezone');
    refuseOffer('refused-invalid-pool-timezone',
                'Charging pool DE*GEF*P1 carries the invalid timeZone Mars/Olympus, genuinely attested by the RNO.',
                invalidZoneProof, berlinControl,
                "The time zone 'Mars/Olympus' of the charging pool 'DE*GEF*P1' is no time zone of a region of the IANA time zone database this reader knows!");

    const overlappingOperatorNet = makeFullOfferNetwork({
        operators: [ makeGefOperator({
            timeZone: 'Europe/Berlin',
            evseGroups: baseGefEvseGroups,
            offers: [
                offerEntity('gef-a', 10, { EVSEGroupIds: [ 'DE*GEF*EG1' ] }),
                offerEntity('gef-b', 20, { chargingStationOperatorIds: [ 'DE*GEF' ] }),
            ],
        }) ],
    });
    const overlappingOperatorProof = buildAttestedOfferProof(overlappingOperatorNet, {
        chargingStationOperators: { ids: [ 'DE*GEF' ], children: { 'DE*GEF': baseGefPlan() } },
    }, 'refused-operator-offers-overlap');
    refuseOffer('refused-operator-offers-overlap',
                'Two operator offers gef-a and gef-b cover DE*GEF*E1*1 at overlapping times, genuinely attested by the RNO.',
                overlappingOperatorProof, berlinControl,
                "The charging tariff offers 'gef-a' and 'gef-b' of the operator 'DE*GEF' overlap at the EVSE 'DE*GEF*E1*1'!");

    const tamperedParsed = parseRaw(berlinControl.text);
    tamperedParsed.roamingNetwork.chargingStationOperators['@leaves'][0]['@entity'].chargingTariffOffers[0].discount.percent = 50;
    const tamperedRoot   = generalProofRootOf(tamperedParsed.roamingNetwork);
    refuseOffer('refused-tampered-discount',
                'The discount of gef-evening is changed from 15% to 50% after the RNO attested the root: the proof leads to another root than its attestations sign.',
                { text: canonical(tamperedParsed), root: tamperedRoot }, berlinControl, attested(0)(tamperedRoot));

    offerRefusals({
        operatorOnly: { network: berlinNetwork,   control: berlinControl },
        withProvider: { network: providerNetwork, control: providerControl },
        buildProof: buildAttestedOfferProof, offersPlan: baseGefPlan, offer: offerEntity, meta: TS_META, accept: acceptOffer, refuse: refuseOffer,
    });

    /** The certificate of the signing key of Beta, its content changed, signed as it is then. */
    const certificateOf = (change = {}, signer = betaIdentity) => {
        const fields = { ...without(certificates[1], 'algorithm', 'keyId', 'value'), ...change };
        for (const property of Object.keys(fields)) if (fields[property] === undefined) delete fields[property];
        const { '@context': context, ...signed } = fields;
        return { ...fields, ...signedBy(signer, CONTEXT + 'signingKeyCertificate/v2', signed) };
    };

    operatorRefusals({
        vector, attested, certificateOf, alpha: alphaIdentity, beta: betaIdentity, alpha2: alphaIdentity2, another: forgedBeta, basis: B('8.6, Key statements, certificates and Verification; 4.1'),
        operator: ({ identity = betaIdentity, certificate: ofBeta = certificates[1], networkId } = {}) =>
                      rnoOf({ statement: keyStatement({ identityKeys: [ alphaIdentity, identity ], networkId }), certificates: [ certificates[0], ofBeta ], identityKeys: [ alphaIdentity, identity ] }),
        proofOf:  (operator) => { const network = networkOf(operator); return proofOf({ network: operator === undefined ? without(network, 'operator') : network }); },
    });

    keyStatementRefusals({ control: chainControl, push: (one) => chains.push(one), signedBy, alpha: alphaIdentity, beta: betaIdentity, alpha2: alphaIdentity2,
                           basis: `${B('8.6, Key statements and Verification')}; WWCP_POI3 RoamingNetworkKeyStatement.TryParse and TryVerifyChain` });

    return vectorFile(
        'WWCP POI 3 SPECIFICATION.md, sections 8.4 to 8.6 and 14.7 (libs/WWCP_POI/SPECIFICATION.md)',
        'Station proofs, key statement chains, and charging tariff offer proofs of the example network of section 6, its operator holding the quorum of section 6, signed with the Ed25519 keys of section 6 and two seeds of their own: what a verifier must take and refuse, checked against a trust anchor at a point in time. Trust anchors and proofs are JSON text, to be read as POI reads JSON.',
        { stationProofs: ids(vectors, 'trust'), keyStatementChains: ids(chains, 'trust (keyStatementChains)'), offerProofs: ids(offerProofs, 'trust (offerProofs)'), trustAnchors: ids(trustAnchorVectors([ alphaIdentity.id, betaIdentity.id, gammaIdentity.id, outsider.id ]), 'trust (trustAnchors)') });

}


export { trustVectors };
