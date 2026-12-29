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

// X.509 v3 certificates (RFC 5280) of public test keys, every signature deterministic: Ed25519; ECDSA on P-256 and
// P-384 with a nonce of the HMAC-SHA-512 of the private key and the hash; RSA PKCS #1 v1.5 and RSASSA-PSS of a salt of
// the hash of the message; ML-DSA, which node:crypto signs hedged, taking a signature of the same input already held.
// Each certificate is verified by node:crypto once made, but where it names one algorithm inside its TBSCertificate and
// another outside, which OpenSSL refuses to read: its signature is verified alone then.

import { constants, createHash, createHmac, createPrivateKey, createPublicKey, sign, verify, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fail } from './config.mjs';
import { bigintOf, bytesOf, modulo } from './crypto.mjs';


// ---- DER ------------------------------------------------------------------------------------------------------------

function tlv(tag, ...parts) {
    const body = Buffer.concat(parts);
    const n    = body.length;
    const head = n < 0x80    ? [ n ]
               : n < 0x100   ? [ 0x81, n ]
               : n < 0x10000 ? [ 0x82, n >> 8, n & 0xff ]
               :               [ 0x83, n >> 16, (n >> 8) & 0xff, n & 0xff ];
    return Buffer.concat([ Buffer.of(tag, ...head), body ]);
}

const seq         = (...parts) => tlv(0x30, ...parts);
const set         = (...parts) => tlv(0x31, ...parts);
const NULL        = Buffer.of(0x05, 0x00);
const octetString = (bytes) => tlv(0x04, bytes);
const boolean     = (value) => Buffer.of(0x01, 0x01, value ? 0xff : 0x00);

function oid(dotted) {
    const [ first, second, ...rest ] = dotted.split('.').map(Number);
    const bytes = [ 40 * first + second ];
    for (const value of rest) {
        const arcs = [ value & 0x7f ];
        for (let more = Math.floor(value / 128); more > 0; more = Math.floor(more / 128))
            arcs.unshift((more & 0x7f) | 0x80);
        bytes.push(...arcs);
    }
    return tlv(0x06, Buffer.from(bytes));
}

function integer(value) {
    const hex   = value.toString(16);
    let   bytes = Buffer.from(hex.length % 2 === 0 ? hex : '0' + hex, 'hex');
    if (bytes[0] & 0x80)
        bytes = Buffer.concat([ Buffer.of(0x00), bytes ]);
    return tlv(0x02, bytes);
}

const nameOf = (commonName) => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(commonName, 'utf8')))));

function utcTime(isoText) {
    const d   = new Date(isoText);
    const pad = (n) => String(n).padStart(2, '0');
    return tlv(0x17, Buffer.from(`${pad(d.getUTCFullYear() % 100)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`, 'ascii'));
}

/** The elements of a DER SEQUENCE, each as its bytes. */
function elementsOf(bytes) {
    const lengthAt = (offset) => {
        const first = bytes[offset + 1];
        if (first < 0x80) return [ 2, first ];
        const count = first & 0x7f;
        return [ 2 + count, bytes.subarray(offset + 2, offset + 2 + count).reduce((sum, byte) => sum * 256 + byte, 0) ];
    };
    const [ head, length ] = lengthAt(0);
    if (bytes[0] !== 0x30 || head + length !== bytes.length)
        return undefined;
    const elements = [];
    for (let offset = head; offset < bytes.length; ) {
        const [ h, l ] = lengthAt(offset);
        elements.push(bytes.subarray(offset, offset + h + l));
        offset += h + l;
    }
    return elements;
}


// ---- Extensions and algorithms --------------------------------------------------------------------------------------

const extension = (id, critical, value) => seq(oid(id), ...(critical ? [ boolean(true) ] : []), octetString(value));

/** keyUsage as its BIT STRING: keyCertSign and cRLSign of a CA, digitalSignature of an end-entity certificate. */
const KEY_USAGE = { CA: Buffer.of(0x03, 0x02, 0x01, 0x06), LEAF: Buffer.of(0x03, 0x02, 0x07, 0x80) };

const EXTENSIONS = {
    basicConstraints:     ({ cA, pathLength, critical = true }) =>
                              extension('2.5.29.19', critical, seq(...(cA ? [ boolean(true) ] : []), ...(pathLength === undefined ? [] : [ integer(BigInt(pathLength)) ]))),
    keyUsage:             (bits, critical = true) => extension('2.5.29.15', critical, bits),
    extendedKeyUsage:     (purposes, critical) => extension('2.5.29.37', critical, seq(...purposes.map(oid))),
    anyPolicy:            (critical) => extension('2.5.29.32', critical, seq(seq(oid('2.5.29.32.0')))),
    raw:                  (id, critical, value) => extension(id, critical, value),
};

const HASH_OID = { sha1: '1.3.14.3.2.26', sha256: '2.16.840.1.101.3.4.2.1', sha384: '2.16.840.1.101.3.4.2.2', sha512: '2.16.840.1.101.3.4.2.3' };

const ALGORITHMS = {
    Ed25519:      seq(oid('1.3.101.112')),
    ecdsa:        { sha1: seq(oid('1.2.840.10045.4.1')), sha256: seq(oid('1.2.840.10045.4.3.2')), sha384: seq(oid('1.2.840.10045.4.3.3')), sha512: seq(oid('1.2.840.10045.4.3.4')) },
    rsa:          { sha256: seq(oid('1.2.840.113549.1.1.11'), NULL), sha384: seq(oid('1.2.840.113549.1.1.12'), NULL), sha512: seq(oid('1.2.840.113549.1.1.13'), NULL) },
    // RSASSA-PSS of RFC 4055: of empty parameters, its defaults SHA-1, MGF1 of SHA-1 and a salt of 20 bytes
    pss:          (hash) => hash === 'sha1'
                                ? seq(oid('1.2.840.113549.1.1.10'), seq())
                                : seq(oid('1.2.840.113549.1.1.10'), seq(tlv(0xa0, seq(oid(HASH_OID[hash]), NULL)),
                                                                        tlv(0xa1, seq(oid('1.2.840.113549.1.1.8'), seq(oid(HASH_OID[hash]), NULL))),
                                                                        tlv(0xa2, integer(BigInt(createHash(hash).digest().length))))),
    'ML-DSA-65':  seq(oid('2.16.840.1.101.3.4.3.18')),
};


// ---- Signers: { spki, publicKey, algorithm, sign(tbs), check(tbs, signature) } ----------------------------------------

/** An Ed25519 key of a 32 byte seed of one byte repeated. */
function ed25519Signer(seedByte) {
    const key = createPrivateKey({ key: Buffer.concat([ Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seedByte) ]), format: 'der', type: 'pkcs8' });
    const publicKey = createPublicKey(key);
    return {
        spki:       publicKey.export({ format: 'der', type: 'spki' }),
        publicKey,
        algorithm:  ALGORITHMS.Ed25519,
        sign:       (tbs) => sign(null, tbs, key),
        check:      (tbs, signature) => verify(null, tbs, publicKey, signature),
    };
}

const CURVES = {
    'P-256': { oid: '1.2.840.10045.3.1.7', size: 32,
               p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
               a: 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn,
               n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
               G: [ 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n ] },
    'P-384': { oid: '1.3.132.0.34', size: 48,
               p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
               a: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffcn,
               n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
               G: [ 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
                    0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn ] },
};

function inverseOf(a, m) {
    let [ r0, r1, t0, t1 ] = [ modulo(a, m), m, 1n, 0n ];
    while (r1 !== 0n) {
        const q = r0 / r1;
        [ r0, r1 ] = [ r1, r0 - q * r1 ];
        [ t0, t1 ] = [ t1, t0 - q * t1 ];
    }
    if (r0 !== 1n)
        fail('x509: no inverse');
    return modulo(t0, m);
}

function curveAdd(curve, P, Q) {
    if (P === null) return Q;
    if (Q === null) return P;
    if (P[0] === Q[0] && modulo(P[1] + Q[1], curve.p) === 0n)
        return null;
    const lambda = P[0] === Q[0] ? modulo(3n * P[0] * P[0] + curve.a, curve.p) * inverseOf(2n * P[1], curve.p) % curve.p
                                 : modulo(Q[1] - P[1], curve.p) * inverseOf(Q[0] - P[0], curve.p) % curve.p;
    const x = modulo(lambda * lambda - P[0] - Q[0], curve.p);
    return [ x, modulo(lambda * (P[0] - x) - P[1], curve.p) ];
}

const curveTimes = (curve, k, P = curve.G) => [ ...k.toString(2) ].reduce((sum, bit) => bit === '1' ? curveAdd(curve, curveAdd(curve, sum, sum), P) : curveAdd(curve, sum, sum), null);

/** An ECDSA key of a label, its scalar the SHA-512 of the label in [1, n - 1]; signs with the hash it is asked for. */
function ecdsaSigner(curveName, label) {
    const curve   = CURVES[curveName];
    const d       = modulo(bigintOf(createHash('sha512').update(label, 'utf8').digest()), curve.n - 1n) + 1n;
    const [ x, y ] = curveTimes(curve, d);
    const spki    = seq(seq(oid('1.2.840.10045.2.1'), oid(curve.oid)), tlv(0x03, Buffer.of(0x00, 0x04), bytesOf(x, curve.size), bytesOf(y, curve.size)));
    const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    const nBits   = curve.n.toString(2).length;
    const scalarOf = (hash) => { const e = bigintOf(hash); return hash.length * 8 > nBits ? e >> BigInt(hash.length * 8 - nBits) : e; };
    const as = (hashName) => ({
        spki, publicKey,
        algorithm:  ALGORITHMS.ecdsa[hashName],
        sign:       (tbs) => {
            const hash = createHash(hashName).update(tbs).digest();
            for (let counter = 0; ; counter++) {
                const k = modulo(bigintOf(createHmac('sha512', bytesOf(d, curve.size)).update(Buffer.concat([ hash, Buffer.of(counter) ])).digest()), curve.n - 1n) + 1n;
                const r = modulo(curveTimes(curve, k)[0], curve.n);
                const s = modulo(inverseOf(k, curve.n) * (scalarOf(hash) + r * d), curve.n);
                if (r !== 0n && s !== 0n)
                    return seq(integer(r), integer(s));
            }
        },
        check:      (tbs, signature) => verify(hashName, tbs, publicKey, signature),
    });
    return { spki, publicKey, as };
}

const modPow = (base, exponent, m) => {
    let result = 1n;
    for (base = modulo(base, m); exponent > 0n; exponent >>= 1n, base = base * base % m)
        if (exponent & 1n) result = result * base % m;
    return result;
};

const SMALL_PRIMES = [ 2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n ];

function isProbablePrime(n) {
    if (n < 2n) return false;
    for (const p of SMALL_PRIMES)
        if (n % p === 0n) return n === p;
    let [ d, r ] = [ n - 1n, 0 ];
    for (; d % 2n === 0n; d /= 2n) r++;
    witness: for (const a of SMALL_PRIMES) {
        let x = modPow(a, d, n);
        if (x === 1n || x === n - 1n) continue;
        for (let i = 1; i < r; i++) {
            x = x * x % n;
            if (x === n - 1n) continue witness;
        }
        return false;
    }
    return true;
}

/** The first probable prime of the given bits at or after the SHA-512 of a label, its two top bits set, p - 1 prime to 65537. */
function primeOf(label, bits) {
    let candidate = bigintOf(createHash('sha512').update(label, 'utf8').digest()) >> BigInt(512 - bits);
    candidate |= (3n << BigInt(bits - 2)) | 1n;
    while (!isProbablePrime(candidate) || (candidate - 1n) % 65537n === 0n)
        candidate += 2n;
    return candidate;
}

/** An RSA key of two primes, e = 65537: PKCS #1 v1.5 signatures, and RSASSA-PSS of a salt of the hash of the message. */
function rsaSigner(p, q) {
    const e    = 65537n;
    const n    = p * q;
    const d    = inverseOf(e, (p - 1n) * (q - 1n));
    const size = Math.ceil(n.toString(2).length / 8);
    const url  = (value) => bytesOf(value, Math.ceil(value.toString(16).length / 2)).toString('base64url');
    const key  = createPrivateKey({ key: { kty: 'RSA', n: url(n), e: url(e), d: url(d), p: url(p), q: url(q), dp: url(d % (p - 1n)), dq: url(d % (q - 1n)), qi: url(inverseOf(q, p)) }, format: 'jwk' });
    const publicKey = createPublicKey(key);
    const spki = publicKey.export({ format: 'der', type: 'spki' });
    const mgf1 = (hashName, seed, length) => {
        const parts = [];
        for (let counter = 0; Buffer.concat(parts).length < length; counter++)
            parts.push(createHash(hashName).update(Buffer.concat([ seed, Buffer.of(counter >>> 24, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff) ])).digest());
        return Buffer.concat(parts).subarray(0, length);
    };
    return {
        spki, publicKey, bits: n.toString(2).length,
        pkcs1: (hashName) => ({
            spki, publicKey,
            algorithm:  ALGORITHMS.rsa[hashName],
            sign:       (tbs) => sign(hashName, tbs, key),
            check:      (tbs, signature) => verify(hashName, tbs, publicKey, signature),
        }),
        // EMSA-PSS of RFC 8017, 9.1.1, the salt as long as the hash: the first bytes of the hash of the hash of the message
        pss: (hashName) => ({
            spki, publicKey,
            algorithm:  ALGORITHMS.pss(hashName),
            sign:       (tbs) => {
                const mHash  = createHash(hashName).update(tbs).digest();
                const salt   = createHash(hashName).update(mHash).digest();
                const emBits = n.toString(2).length - 1;
                const emLen  = Math.ceil(emBits / 8);
                const H      = createHash(hashName).update(Buffer.concat([ Buffer.alloc(8), mHash, salt ])).digest();
                const DB     = Buffer.concat([ Buffer.alloc(emLen - salt.length - H.length - 2), Buffer.of(0x01), salt ]);
                const masked = Buffer.from(mgf1(hashName, H, DB.length).map((byte, i) => byte ^ DB[i]));
                masked[0] &= 0xff >> (8 * emLen - emBits);
                return bytesOf(modPow(bigintOf(Buffer.concat([ masked, H, Buffer.of(0xbc) ])), d, n), size);
            },
            check:      (tbs, signature) => verify(hashName, tbs, { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: createHash(hashName).digest().length }, signature),
        }),
    };
}

/**
 * An ML-DSA-65 key of a 32 byte seed (PKCS #8 of RFC 9881, the seed alone). node:crypto signs hedged: a signature of
 * the same TBSCertificate already held (heldSignatures) is taken, if one verifies, and a new one made only else.
 */
function mlDsa65Signer(seedHex, heldSignatures) {
    const key = createPrivateKey({ key: Buffer.concat([ Buffer.from('3034020100300b0609608648016503040312' + '04228020', 'hex'), Buffer.from(seedHex, 'hex') ]), format: 'der', type: 'pkcs8' });
    const publicKey = createPublicKey(key);
    const check = (tbs, signature) => verify(null, tbs, publicKey, signature);
    return {
        spki:       publicKey.export({ format: 'der', type: 'spki' }),
        publicKey,
        algorithm:  ALGORITHMS['ML-DSA-65'],
        sign:       (tbs) => (heldSignatures.get(tbs.toString('hex')) ?? []).find(signature => check(tbs, signature)) ?? sign(null, tbs, key),
        check,
    };
}

/** The signatures of the certificates in the strings of a JSON file, by the hex of their TBSCertificate. */
function heldCertificateSignatures(path) {
    const held = new Map();
    if (!existsSync(path))
        return held;
    const visit = (value) => {
        if (typeof value === 'string') {
            if (!/^MI[A-Za-z0-9+/]{20,}={0,2}$/.test(value))
                return;
            const elements = elementsOf(Buffer.from(value, 'base64'));
            if (elements?.length === 3 && elements[2][0] === 0x03) {
                const tbs = elements[0].toString('hex');
                held.set(tbs, [ ...(held.get(tbs) ?? []), bitStringContent(elements[2]) ]);
            }
        }
        else if (value !== null && typeof value === 'object')
            Object.values(value).forEach(visit);
    };
    visit(JSON.parse(readFileSync(path, 'utf8')));
    return held;
}

/** The bytes of a DER BIT STRING without its count of unused bits. */
function bitStringContent(bitString) {
    const first = bitString[1];
    const head  = first < 0x80 ? 2 : 2 + (first & 0x7f);
    return bitString.subarray(head + 1);
}


// ---- Certificates ---------------------------------------------------------------------------------------------------

/**
 * A certificate in Base64 DER: of version 3 (or 1, without extensions), its TBSCertificate naming the algorithm of its
 * signer unless another is given (tbsAlgorithm), signed by the signer and verified by node:crypto. Its validity and the
 * name of its issuer may be given as their DER; rawX509 verifies the signature alone, of a certificate no parser takes.
 */
function certificate({ version = 3, serial, issuer, subject, notBefore, notAfter, spki, extensions = [], signer, tbsAlgorithm, validity, issuerName, rawX509 = false }) {
    const tbs = seq(
        ...(version === 3 ? [ tlv(0xa0, integer(2n)) ] : []),
        integer(BigInt(serial)),
        tbsAlgorithm ?? signer.algorithm,
        issuerName ?? nameOf(issuer),
        validity ?? seq(utcTime(notBefore), utcTime(notAfter)),
        nameOf(subject),
        spki,
        ...(extensions.length === 0 ? [] : [ tlv(0xa3, seq(...extensions)) ]),
    );
    const signature = signer.sign(tbs);
    const der       = seq(tbs, signer.algorithm, tlv(0x03, Buffer.of(0x00), signature));
    const verified  = tbsAlgorithm === undefined && !rawX509 ? new X509Certificate(der).verify(signer.publicKey) : signer.check(tbs, signature);
    if (!verified)
        fail(`x509: node:crypto does not verify the certificate '${subject}' (serial ${serial})`);
    return der.toString('base64');
}

export { ALGORITHMS, CURVES, EXTENSIONS, KEY_USAGE, NULL, certificate, ecdsaSigner, ed25519Signer, heldCertificateSignatures, mlDsa65Signer, oid, primeOf, rsaSigner, seq, tlv, utcTime };
