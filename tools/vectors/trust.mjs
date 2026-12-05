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

import { CONTEXT, SPEC, anchor, fail } from '../lib/config.mjs';
import { coseKeyOf, ed25519, ed25519Verify, sha256, utf8 } from '../lib/crypto.mjs';
import { RAW, canonical, effectiveTreeOf, parseRaw } from '../lib/encoding.mjs';
import { ids, quoted, vectorFile } from '../lib/io.mjs';
import { INVALID_SIGNATURE, chainControlOf } from '../lib/poi.mjs';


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
        const input = canonical({ '@context': context, algorithm: 'Ed25519', keyId: signer.id, ...fields });
        return { algorithm: 'Ed25519', keyId: signer.id, value: signer.sign(input) };
    };

    const keyStatement = ({ operatorId = 'DE*RNO', signers = [ alphaIdentity, betaIdentity ], identityKeys = [ alphaIdentity, betaIdentity ] } = {}) => {
        const fields = { roamingNetworkId: 'rn1', roamingNetworkOperatorId: operatorId, identityKeys: inOrder(identityKeys), minConsensus: 2,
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

    const vectors = [];
    const vector  = (id, expected, description, basis, { proof = proofOf(), anchor: trust = trustAnchor(), at = '2026-10-17T18:05:00.000Z', ...more } = {}) =>
        vectors.push({ id: `trust-${id}`, description, basis, expected, trustAnchor: trust, at, evseId: 'DE*GEF*E1*1', root: `effectiveTree:sha256:hex:${proof.root}`, proof: proof.text, ...more });

    const B = (section) => `${SPEC}, ${section}`;

    const withKey = (signing, certifier = betaIdentity) =>
        proofOf({ network: networkOf(rnoOf({ certificates: [ certificates[0], certificate(signing, certifier) ] })), attest: (root) => [ attestation(alphaSigning, root), attestation(signing, root) ] });

    vector('valid',                'accepted', 'Attested by the signing keys of both holders, each certified by the identity key of its holder, which the trust anchor pins; within the validity of the attestations.', B('8.4 to 8.6'));
    vector('expired',              'refused',  'A minute after the attestations ended (validUntil).', B('8.5'), { at: '2026-10-17T18:16:00.000Z' });
    vector('future',               'refused',  'A second before the attestations were signed, the key statement and the certificates valid: an attestation of the future is no attestation now.', `${B('8.5, Validity')}; csharp-review 7`,
           { at: '2026-10-17T17:59:59.000Z' });
    vector('one-holder',           'refused',  'Attested by Alpha only, where the quorum takes two holders.', B('8.5, Trust'),
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root) ] }) });
    vector('one-holder-twice',     'refused',  'Attested twice by the signing key of Alpha: one holder.', B('8.5, Trust'),
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(alphaSigning, root, { at: '2026-10-17T18:01:00.000Z', until: '2026-10-17T18:16:00.000Z' }) ] }) });
    vector('subject',              'refused',  'Alpha attests the root, Beta only the digest of DE*GEF (a subject): a subject attests one entity, not the root, and does not count for the proof.', `${B('8.5, Subject')}; csharp-review 6`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root, { subject: { entityType: 'ChargingStationOperator', entityId: 'DE*GEF', digest: gefDigest } }) ] }) });
    vector('role',                 'refused',  'Beta attests the root in the role of a witness: the roaming network operator attests its versions.', `${B('8.5')}; csharp-review 6`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root, { role: 'witness' }) ] }) });
    vector('no-valid-until',       'refused',  'Attestations without validUntil, two weeks later, the key statement and the certificates still valid: an attestation gives its validUntil, so that none is valid forever.', `${B('8.5, Validity')}; csharp-review 7`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root, { until: null }), attestation(betaSigning, root, { until: null }) ] }), at: '2026-11-01T00:00:00.000Z' });
    vector('a-day',                'accepted', 'Attestations valid for 24 hours, the longest an attestation is valid, an hour before they end.', `${B('8.5, Validity')}; csharp-review 7`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root, { until: '2026-10-18T18:00:00.000Z' }), attestation(betaSigning, root, { until: '2026-10-18T18:00:00.000Z' }) ] }), at: '2026-10-18T17:00:00.000Z' });
    vector('too-long',             'refused',  'Attestations valid for 24 hours and a millisecond, checked within them: an attestation is valid for 24 hours at most.', `${B('8.5, Validity')}; csharp-review 7`,
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root, { until: '2026-10-18T18:00:00.001Z' }), attestation(betaSigning, root, { until: '2026-10-18T18:00:00.001Z' }) ] }) });
    vector('certificate-operator', 'refused',  'The certificate of the signing key of Beta names another roaming network operator.', `${B('8.6')}; csharp-review 19`,
           { proof: proofOf({ network: networkOf(rnoOf({ certificates: [ certificates[0], certificate(betaSigning, betaIdentity, { operatorId: 'DE*XYZ' }) ] })) }) });
    vector('statement-operator',   'refused',  'The key statement names another roaming network operator.', `${B('8.6')}; csharp-review 19`,
           { proof: proofOf({ network: networkOf(rnoOf({ statement: keyStatement({ operatorId: 'DE*XYZ' }), certificates })) }) });
    vector('usage',                'refused',  'The signing key of Beta may sign tariffs only, not for the party.', B('8.5, Trust; 4.1'),
           { proof: withKey(signingKey(seeds.betaSigning, 'Beta', { usages: [ 'tariffs' ] })) });
    vector('key-expired',          'refused',  'The signing key of Beta expired before it attested (notAfter).', B('8.6'),
           { proof: withKey(signingKey(seeds.betaSigning, 'Beta', { notAfter: '2026-10-17T12:00:00.000Z' })) });
    vector('key-ended',            'refused',  'The signing key of Beta ended (notAfter) after it attested and before the time checked, its attestation still valid: the key of an attestation is valid when it attested and when it is checked, its signedAt being the choice of its signer.', `${B('8.5, Validity; 8.6')}; csharp-review 7`,
           { proof: withKey(signingKey(seeds.betaSigning, 'Beta', { notAfter: '2026-10-17T18:02:00.000Z' })) });
    vector('certified-by-other',   'refused',  'The signing key of Beta certified by the identity key of Alpha: each holder certifies its own signing keys only.', B('8.6'),
           { proof: withKey(betaSigning, alphaIdentity) });
    vector('uncertified',          'refused',  'Beta attests with a key no certificate names.', B('8.5, Trust'),
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(signingKey(seeds.outsider, 'Beta'), root) ] }) });
    vector('anchor-other-keys',    'refused',  'A trust anchor pinning other identity keys.', B('8.6'),
           { anchor: trustAnchor({ keys: [ outsider.id, betaIdentity.id ] }) });
    vector('anchor-quorum-1',      'refused',  'A trust anchor of minConsensus 1, Alpha alone attesting: the quorum of the key statement, two, is the larger.', B('8.6'),
           { anchor: trustAnchor({ minConsensus: 1 }), proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root) ] }) });
    vector('other-network',        'refused',  'Beta attests a version of another roaming network.', B('8.5'),
           { proof: proofOf({ attest: (root) => [ attestation(alphaSigning, root), attestation(betaSigning, root, { networkId: 'rn2' }) ] }) });
    vector('entity',               'refused',  'The EVSE changed after the attestations: the proof leads to another root than they attest.', B('8.4'),
           { proof: (() => { const signed = rootOf(networkOf(rnoOf({ certificates }))); const changed = networkOf(rnoOf({ certificates }), { ...evse, maxPower: 350000 });
                             return { text: proofText(changed, [ attestation(alphaSigning, signed), attestation(betaSigning, signed) ]), root: rootOf(changed) }; })() });
    vector('signature',            'refused',  'The signature of Beta replaced by the one of Alpha.', B('8.5'),
           { proof: proofOf({ attest: (root) => { const alpha = attestation(alphaSigning, root); return [ alpha, { ...attestation(betaSigning, root), value: alpha.value } ]; } }) });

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
           { anchor: alphaTwice,
             proof:  (() => { const identityKeys = [ alphaIdentity, namedAs(alphaIdentity2, 'Beta'), betaIdentity ];
                              return proofOf({ network: networkOf(rnoOf({ statement: keyStatement({ identityKeys, signers: [ alphaIdentity, alphaIdentity2 ] }), certificates: [ certificates[0], certificate(forgedBeta, alphaIdentity2) ], identityKeys })),
                                               attest:  (root) => [ attestation(alphaSigning, root), attestation(forgedBeta, root) ] }); })() });
    vector('holder-unnamed-key',   'refused',  'The key statement, signed by Alpha and Beta, names the second identity key of Alpha only; the operator names the first one as one of "Beta", which certifies a signing key of "Beta": the trust anchor names that key as one of Alpha, so its attestation counts for Alpha, and Alpha alone attests.', `${B('8.6, Verification')}; csharp-review 1`,
           { anchor: alphaTwice,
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

    const UNTIL = '2027-10-17T00:00:00.000Z';

    const statementOf = ({ keys, minConsensus, signedAt, signers, validUntil = UNTIL, networkId = 'rn1', operatorId = 'DE*RNO' }) => {
        const fields = { roamingNetworkId: networkId, roamingNetworkOperatorId: operatorId, identityKeys: inOrder(keys), minConsensus, signedAt, validUntil };
        return { ...fields, signatures: signers.map(signer => signedBy(signer, CONTEXT + 'keyStatement/v3', fields)) };
    };

    const chainControl = chainControlOf((identityKey, signature, input) => ed25519Verify(publicKeyOf(identityKey['@id']), input, signature.value));

    const chains = [];

    /** A chain of key statements against the identity keys trusted per holder: taken with the holders of the last one, or refused for the reason the control gives. */
    const chain = (id, expected, description, basis, statements, trusted, { at = '2026-10-21T00:00:00.000Z', minConsensus, otherIdentityKeys, ...more } = {}) => {

        let holderOf, error;

        try { holderOf = chainControl(statements, trusted.map(holder => holder.map(identity => identity.id)), { minConsensus, at, otherIdentityKeys: otherIdentityKeys?.map(identity => identity.json) }); }
        catch (thrown) { error = thrown.message; }

        if ((error === undefined) !== (expected === 'accepted'))
            fail(`trust chain-${id}: expected ${expected}, the control ${error === undefined ? 'takes it' : `refuses it: ${error}`}`);

        chains.push({ id: `chain-${id}`, description, basis, expected,
                      // What both implementations say; a signature that does not verify each words its own way.
                      ...(error === undefined ? {} : { reason: error.replace(INVALID_SIGNATURE, '').trimEnd() }),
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

    // A single statement in a proof: the same rule, 8.6, Verification.
    vector('statement-signer-not-named', 'accepted', 'The key statement carries, next to the signatures of Alpha and Beta, one of an identity key neither it nor the operator names: passed over, it counts for nothing.', `${B('8.6, Embedding and Verification')}; WWCP_POI 5219653`,
           { proof: proofOf({ network: networkOf(rnoOf({ statement: keyStatement({ signers: [ alphaIdentity, betaIdentity, gammaIdentity ] }), certificates })) }) });

    return vectorFile(
        'WWCP POI 3 SPECIFICATION.md, sections 8.4 to 8.6 (libs/WWCP_POI/SPECIFICATION.md)',
        'Station proofs of the example network of section 6, its operator holding the quorum of section 6, signed with the Ed25519 keys of section 6 and two seeds of their own: what a verifier must take and refuse, checked against a trust anchor at a point in time. Trust anchors and proofs are JSON text, to be read as POI reads JSON.',
        { stationProofs: ids(vectors, 'trust'), keyStatementChains: ids(chains, 'trust (keyStatementChains)') });

}


export { trustVectors };
