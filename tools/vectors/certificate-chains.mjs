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

// The certificate chains of the measurement key of a meter by the rules of SPECIFICATION.md 14.1 (WWCP_POI bab34e7):
// at most 4 certificates, each once, of version 3, of one signature algorithm inside and outside its TBSCertificate,
// no extension twice, none critical a verifier does not evaluate, pathLenConstraint counting the intermediate CAs that
// are not self-issued, no end-entity CA, a critical extendedKeyUsage of the end entity holding anyExtendedKeyUsage, and
// each signature of SHA-2, EdDSA or ML-DSA by a key of an accepted algorithm, RSA of at least 2048 bits. Every chain
// is given to the key of the meter of the session (P-256) in a station proof attested again; the CA certificates a
// caller trusts are given apart.

import { join } from 'node:path';
import { OWN_CHARGY_DIR } from '../lib/config.mjs';
import { sha256 } from '../lib/crypto.mjs';
import { ALGORITHMS, EXTENSIONS, KEY_USAGE, certificate, ecdsaSigner, ed25519Signer, heldCertificateSignatures, mlDsa65Signer, primeOf, rsaSigner } from '../lib/x509.mjs';

const FILE = 'POIPrices/meter-certificate-chains.json';

const CA_FROM   = '2026-01-01T00:00:00.000Z', CA_UNTIL   = '2030-01-01T00:00:00.000Z';
const LEAF_FROM = '2026-01-01T00:00:00.000Z', LEAF_UNTIL = '2028-01-01T00:00:00.000Z';
const METER     = 'CHARGY-POI-METER-001';
const CLIENT_AUTH = '1.3.6.1.5.5.7.3.2', ANY_EXTENDED_KEY_USAGE = '2.5.29.37.0';

/**
 * The document of the chains: the CA certificates a caller trusts (trusted) and, of each chain, the station proof of the
 * session giving it to the key of its meter (proofs), attested again by reattestAt.
 */
function buildCertificateChains({ baseSessionProof, reattestAt, evseMeterOf, generatedAt }) {

    const held     = heldCertificateSignatures(join(OWN_CHARGY_DIR, FILE));
    const meterKey = evseMeterOf(baseSessionProof).publicKeys[0];
    const leafSPKI = Buffer.from(meterKey.key, 'base64');
    if (sha256(leafSPKI) !== meterKey['@id'])
        throw new Error(`${FILE}: the key of the meter of the session is not identified by the SHA-256 of its SubjectPublicKeyInfo`);

    let serial = 100;
    const ca = (subject, signer, spki, { issuer = subject, pathLength, extra = [], basic } = {}) => certificate({
        serial: serial++, issuer, subject, notBefore: CA_FROM, notAfter: CA_UNTIL, spki, signer,
        extensions: [ basic ?? EXTENSIONS.basicConstraints({ cA: true, pathLength }), EXTENSIONS.keyUsage(KEY_USAGE.CA), ...extra ],
    });
    const leaf = (issuer, signer, { extensions, ...more } = {}) => certificate({
        serial: serial++, issuer, subject: METER, notBefore: LEAF_FROM, notAfter: LEAF_UNTIL, spki: leafSPKI, signer,
        extensions: extensions ?? [ EXTENSIONS.basicConstraints({ cA: false }), EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ], ...more,
    });
    const LEAF_EXTENSIONS = [ EXTENSIONS.basicConstraints({ cA: false }), EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ];

    // Ed25519 CAs: a root, a root of each pathLenConstraint and with certificatePolicies, three intermediates, one
    // self-issued (of the name of the root, a key of its own)
    const ROOT = 'POI Test Root CA', I1 = 'POI Test Intermediate CA 1', I2 = 'POI Test Intermediate CA 2', I3 = 'POI Test Intermediate CA 3';
    const rootKey = ed25519Signer(185), i1Key = ed25519Signer(186), i2Key = ed25519Signer(187), i3Key = ed25519Signer(188), selfIssuedKey = ed25519Signer(189);

    const root                 = ca(ROOT, rootKey, rootKey.spki);
    const rootPathLength0      = ca(ROOT, rootKey, rootKey.spki, { pathLength: 0 });
    const rootPathLength1      = ca(ROOT, rootKey, rootKey.spki, { pathLength: 1 });
    const rootPolicies         = ca(ROOT, rootKey, rootKey.spki, { extra: [ EXTENSIONS.anyPolicy(false) ] });
    const rootCriticalPolicies = ca(ROOT, rootKey, rootKey.spki, { extra: [ EXTENSIONS.anyPolicy(true) ] });
    const i1ByRoot             = ca(I1, rootKey, i1Key.spki, { issuer: ROOT });
    const i1ByI2               = ca(I1, i2Key, i1Key.spki, { issuer: I2 });
    const i2ByRoot             = ca(I2, rootKey, i2Key.spki, { issuer: ROOT });
    const i2ByI3               = ca(I2, i3Key, i2Key.spki, { issuer: I3 });
    const i3ByRoot             = ca(I3, rootKey, i3Key.spki, { issuer: ROOT });
    const selfIssued           = ca(ROOT, rootKey, selfIssuedKey.spki);

    const byRoot = (options) => leaf(ROOT, rootKey, options);
    const leafByRoot = byRoot();
    const leafByI1   = leaf(I1, i1Key);

    // ECDSA, RSA and ML-DSA CAs
    const EC_ROOT = 'POI Test P-256 Root CA', P384_ROOT = 'POI Test P-384 Root CA', RSA_ROOT = 'POI Test RSA-2048 Root CA',
          RSA1024_ROOT = 'POI Test RSA-1024 Root CA', MLDSA_ROOT = 'POI Test ML-DSA-65 Root CA';
    const ecKey      = ecdsaSigner('P-256', 'POI Test P-256 Root CA, a public test key');
    const p384Key    = ecdsaSigner('P-384', 'POI Test P-384 Root CA, a public test key');
    const rsaKey     = rsaSigner(primeOf('POI Test RSA-2048 Root CA, a public test key: p', 1024), primeOf('POI Test RSA-2048 Root CA, a public test key: q', 1024));
    const rsa1024Key = rsaSigner(primeOf('POI Test RSA-1024 Root CA, a public test key: p', 512), primeOf('POI Test RSA-1024 Root CA, a public test key: q', 512));
    const mlDsaKey   = mlDsa65Signer(sha256(Buffer.from('POI Test ML-DSA-65 Root CA, a public test key', 'utf8')), held);
    if (rsaKey.bits !== 2048 || rsa1024Key.bits !== 1024)
        throw new Error(`${FILE}: RSA keys of ${rsaKey.bits} and ${rsa1024Key.bits} bits, not of 2048 and 1024`);

    const ecRoot      = ca(EC_ROOT, ecKey.as('sha256'), ecKey.spki);
    const p384Root    = ca(P384_ROOT, p384Key.as('sha384'), p384Key.spki);
    const rsaRoot     = ca(RSA_ROOT, rsaKey.pkcs1('sha256'), rsaKey.spki);
    const rsa1024Root = ca(RSA1024_ROOT, rsa1024Key.pkcs1('sha256'), rsa1024Key.spki);
    const mlDsaRoot   = ca(MLDSA_ROOT, mlDsaKey, mlDsaKey.spki);

    const chains = {
        valid:                       [ leafByRoot, root ],
        leafOnly:                    [ leafByRoot ],
        fourCertificates:            [ leafByI1, i1ByI2, i2ByRoot, root ],
        fiveCertificates:            [ leafByI1, i1ByI2, i2ByI3, i3ByRoot, root ],
        duplicate:                   [ leafByRoot, root, root ],
        version1:                    [ byRoot({ version: 1, extensions: [] }), root ],
        signatureAlgorithmMismatch:  [ byRoot({ tbsAlgorithm: ALGORITHMS.ecdsa.sha256 }), root ],
        repeatedExtension:           [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ] }), root ],
        leafPolicies:                [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.anyPolicy(false) ] }), root ],
        leafCriticalPolicies:        [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.anyPolicy(true) ] }), root ],
        caPolicies:                  [ leafByRoot, rootPolicies ],
        caCriticalPolicies:          [ leafByRoot, rootCriticalPolicies ],
        intermediate:                [ leafByI1, i1ByRoot ],
        pathLength0:                 [ leafByI1, i1ByRoot, rootPathLength0 ],
        pathLength1:                 [ leafByI1, i1ByRoot, rootPathLength1 ],
        selfIssued:                  [ leaf(ROOT, selfIssuedKey), selfIssued, rootPathLength0 ],
        leafCA:                      [ byRoot({ extensions: [ EXTENSIONS.basicConstraints({ cA: true }), EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ] }), root ],
        criticalEKUWithoutAny:       [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.extendedKeyUsage([ CLIENT_AUTH ], true) ] }), root ],
        criticalEKUWithAny:          [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.extendedKeyUsage([ CLIENT_AUTH, ANY_EXTENDED_KEY_USAGE ], true) ] }), root ],
        nonCriticalEKU:              [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.extendedKeyUsage([ CLIENT_AUTH ], false) ] }), root ],
        ecdsaSHA1:                   [ leaf(EC_ROOT, ecKey.as('sha1')), ecRoot ],
        ecdsaSHA256:                 [ leaf(EC_ROOT, ecKey.as('sha256')), ecRoot ],
        p384:                        [ leaf(P384_ROOT, p384Key.as('sha384')), p384Root ],
        rsaPKCS1:                    [ leaf(RSA_ROOT, rsaKey.pkcs1('sha256')), rsaRoot ],
        rsaPSSDefaults:              [ leaf(RSA_ROOT, rsaKey.pss('sha1')), rsaRoot ],
        rsaPSSSHA256:                [ leaf(RSA_ROOT, rsaKey.pss('sha256')), rsaRoot ],
        rsa1024:                     [ leaf(RSA1024_ROOT, rsa1024Key.pkcs1('sha256')), rsa1024Root ],
        mlDsa65:                     [ leaf(MLDSA_ROOT, mlDsaKey), mlDsaRoot ],
    };

    // Made last, so that the serial numbers of the certificates above stay as they were (WWCP_POI d6252bb)
    const rootRepeatedExtension = ca(ROOT, rootKey, rootKey.spki, { extra: [ EXTENSIONS.keyUsage(KEY_USAGE.CA) ] });

    // Malformed extension DER counterexamples (14.1), allocated after rootRepeatedExtension so serials 100..130 stay fixed
    chains.malformedCriticalEKU = [ byRoot({ extensions: [ ...LEAF_EXTENSIONS, EXTENSIONS.raw('2.5.29.37', true, Buffer.of(0x04, 0x01, 0x00)) ], rawX509: true }), root ];
    chains.negativePathLength   = [ byRoot({ extensions: [ EXTENSIONS.raw('2.5.29.19', true, Buffer.from('30060101ff0201ff', 'hex')), EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ], rawX509: true }), root ];
    chains.nonCAWithPathLength  = [ byRoot({ extensions: [ EXTENSIONS.raw('2.5.29.19', true, Buffer.from('3003020100', 'hex')), EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ], rawX509: true }), root ];

    // The root of the same name and key, valid from 2026-06-01 or until 2027-06-01 (P13), made last so that the serial
    // numbers above stay as they were: of a chain it issues, both bounds of the validity include the anchor's.
    const rootFromJune   = certificate({ serial: serial++, issuer: ROOT, subject: ROOT, notBefore: '2026-06-01T00:00:00.000Z', notAfter: CA_UNTIL, spki: rootKey.spki, signer: rootKey,
                                         extensions: [ EXTENSIONS.basicConstraints({ cA: true }), EXTENSIONS.keyUsage(KEY_USAGE.CA) ] });
    const rootUntilJune  = certificate({ serial: serial++, issuer: ROOT, subject: ROOT, notBefore: CA_FROM, notAfter: '2027-06-01T00:00:00.000Z', spki: rootKey.spki, signer: rootKey,
                                         extensions: [ EXTENSIONS.basicConstraints({ cA: true }), EXTENSIONS.keyUsage(KEY_USAGE.CA) ] });

    return {
        generatedAt,
        trusted: { root, rootPathLength0, rootPathLength1, rootCriticalPolicies, rootRepeatedExtension, rootFromJune, rootUntilJune },
        proofs:  Object.fromEntries(Object.entries(chains).map(([ name, certificateChain ]) => [ name, reattestAt(baseSessionProof, proof => {
            evseMeterOf(proof).publicKeys = [ { '@id': meterKey['@id'], key: meterKey.key, certificateChain } ];
        }).proof ])),
    };

}

export { buildCertificateChains };
