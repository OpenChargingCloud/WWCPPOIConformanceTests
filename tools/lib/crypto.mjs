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

import { checkPrimeSync, constants, createHash, createHmac, createPrivateKey, createPublicKey, privateEncrypt, sign, verify } from 'node:crypto';
import { fail } from './config.mjs';


const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sha512 = (bytes) => createHash('sha512').update(bytes).digest('hex');
const utf8   = (text)  => Buffer.from(text, 'utf8');

/** An Ed25519 private key of a 32 byte seed (PKCS #8 of RFC 8410), its raw public key, and deterministic signatures. */
function ed25519(seedHex) {
    const key     = createPrivateKey({ key: Buffer.concat([ Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex') ]), format: 'der', type: 'pkcs8' });
    const spki    = createPublicKey(key).export({ format: 'der', type: 'spki' });
    return {
        publicKey:  spki.subarray(12).toString('base64'),
        sign:       (text) => sign(null, utf8(text), key).toString('base64'),
    };
}

/** The COSE key (RFC 9052, OKP, Ed25519) of a raw public key, in deterministic CBOR: {1: 1, -1: 6, -2: x}. */
const coseKeyOf = (publicKeyBase64) => Buffer.concat([ Buffer.from('a301012006215820', 'hex'), Buffer.from(publicKeyBase64, 'base64') ]).toString('base64');

function ed25519Verify(publicKeyBase64, text, valueBase64) {
    const key = createPublicKey({ key: Buffer.concat([ Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKeyBase64, 'base64') ]), format: 'der', type: 'spki' });
    return verify(null, utf8(text), key, Buffer.from(valueBase64, 'base64'));
}

/** An Ed448 private key of a 57 byte seed (PKCS #8 of RFC 8410), its COSE key (OKP, crv 7) and deterministic signatures. */
function ed448(seedHex) {
    const key     = createPrivateKey({ key: Buffer.concat([ Buffer.from('3047020100300506032b6571043b0439', 'hex'), Buffer.from(seedHex, 'hex') ]), format: 'der', type: 'pkcs8' });
    const raw     = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(12);
    return {
        coseKey:    Buffer.concat([ Buffer.from('a301012007215839', 'hex'), raw ]).toString('base64'),
        sign:       (text) => sign(null, utf8(text), key).toString('base64'),
    };
}


// ---- ECDSA on P-256 with the nonces of RFC 6979, as Styx signs ES256: deterministic as Ed25519 is -------------------

const P256 = {
    p:  0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    n:  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
    G:  [ 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n ],
};

const modulo    = (a, m) => ((a % m) + m) % m;
const bytesOf   = (value, length) => Buffer.from(value.toString(16).padStart(length * 2, '0'), 'hex');
const bigintOf  = (bytes) => BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0'));

function inverse(a, m) {
    let [ result, base, exponent ] = [ 1n, modulo(a, m), m - 2n ];
    for (; exponent > 0n; exponent >>= 1n, base = base * base % m)
        if (exponent & 1n) result = result * base % m;
    return result;
}

/** The sum of two points of P-256 (null: the point at infinity), its a being -3. */
function p256Add(P, Q) {
    if (P === null) return Q;
    if (Q === null) return P;
    const { p } = P256;
    if (P[0] === Q[0] && modulo(P[1] + Q[1], p) === 0n)
        return null;
    const lambda = P[0] === Q[0] ? modulo(3n * P[0] * P[0] - 3n, p) * inverse(2n * P[1], p) % p
                                 : modulo(Q[1] - P[1], p) * inverse(Q[0] - P[0], p) % p;
    const x      = modulo(lambda * lambda - P[0] - Q[0], p);
    return [ x, modulo(lambda * (P[0] - x) - P[1], p) ];
}

const p256Times = (k, P = P256.G) => [ ...k.toString(2) ].reduce((sum, bit) => bit === '1' ? p256Add(p256Add(sum, sum), P) : p256Add(sum, sum), null);

/** The nonce of RFC 6979, section 3.2, for P-256 and SHA-256, of a private key and the hash of a message. */
function rfc6979(d, hash) {
    const { n }  = P256;
    const hmac   = (key, ...data) => createHmac('sha256', key).update(Buffer.concat(data)).digest();
    const x      = bytesOf(d, 32);
    const h1     = bytesOf(modulo(bigintOf(hash), n), 32);
    let   V      = Buffer.alloc(32, 1);
    let   K      = hmac(Buffer.alloc(32, 0), V, Buffer.of(0), x, h1);
    V = hmac(K, V);
    K = hmac(K, V, Buffer.of(1), x, h1);
    V = hmac(K, V);
    for (;;) {
        V = hmac(K, V);
        const k = bigintOf(V);
        if (k >= 1n && k < n)
            return k;
        K = hmac(K, V, Buffer.of(0));
        V = hmac(K, V);
    }
}

/** An ES256 key of a private scalar: its COSE key (EC2, crv 1) and signatures r || s with the nonces of RFC 6979. */
function es256Of(d) {
    const { n }   = P256;
    const [ x, y ] = p256Times(d);
    return {
        coseKey:    Buffer.concat([ Buffer.from('a401022001215820', 'hex'), bytesOf(x, 32), Buffer.from('225820', 'hex'), bytesOf(y, 32) ]).toString('base64'),
        sign:       (text) => {
            const hash = createHash('sha256').update(utf8(text)).digest();
            const k    = rfc6979(d, hash);
            const r    = modulo(p256Times(k)[0], n);
            const s    = modulo(inverse(k, n) * (bigintOf(hash) + r * d), n);
            if (r === 0n || s === 0n)
                fail('ES256: a nonce of RFC 6979 that signs nothing');
            return Buffer.concat([ bytesOf(r, 32), bytesOf(s, 32) ]).toString('base64');
        },
    };
}

/** An ES256 key of a 32 byte seed, its scalar in [1, n - 1]. */
const es256 = (seedHex) => es256Of(modulo(bigintOf(Buffer.from(seedHex, 'hex')), P256.n - 1n) + 1n);


// ---- ML-DSA (FIPS 204) of a 32 byte seed: node:crypto signs hedged, so no two signatures of it are alike -------------

/** The COSE algorithm, the last byte of the OID 2.16.840.1.101.3.4.3.x and the length of the public key of each parameter set. */
const ML_DSA = {
    'ML-DSA-44': { cose: -48, oid: 0x11, length: 1312 },
    'ML-DSA-65': { cose: -49, oid: 0x12, length: 1952 },
    'ML-DSA-87': { cose: -50, oid: 0x13, length: 2592 },
};

/**
 * An ML-DSA private key of a 32 byte seed (PKCS #8 of RFC 9881, the seed alone), its COSE key (AKP: {1: 7, 3: alg,
 * -1: pub}, as WWCP_POI3 writes it) and signatures of node:crypto, pure ML-DSA with the empty context, hedged.
 */
function mlDsa(algorithm, seedHex) {
    const { cose, oid, length } = ML_DSA[algorithm] ?? fail(`no ML-DSA parameter set ${algorithm}`);
    const key  = createPrivateKey({ key: Buffer.concat([ Buffer.from(`3034020100300b06096086480165030403${oid.toString(16)}04228020`, 'hex'), Buffer.from(seedHex, 'hex') ]), format: 'der', type: 'pkcs8' });
    const raw  = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-length);
    const head = Buffer.from([ 0xa3, 0x01, 0x07, 0x03, 0x38, -1 - cose, 0x20, 0x59, length >> 8, length & 0xff ]);
    return {
        coseKey:    Buffer.concat([ head, raw ]).toString('base64'),
        sign:       (text) => sign(null, utf8(text), key).toString('base64'),
    };
}


// ---- RSA (RFC 8017, RFC 8230) of a seed: its primes drawn of SHAKE256 of the seed, so the key is deterministic ------

/** The modular inverse of a modulo m, for any m it is coprime to (extended Euclid). */
function inverseOf(a, m) {
    let [ r0, r1, s0, s1 ] = [ modulo(a, m), m, 1n, 0n ];
    while (r1 !== 0n) {
        const q = r0 / r1;
        [ r0, r1 ] = [ r1, r0 - q * r1 ];
        [ s0, s1 ] = [ s1, s0 - q * s1 ];
    }
    if (r0 !== 1n)
        fail('RSA: no inverse');
    return modulo(s0, m);
}

/** The bytes of an unsigned integer, big-endian and without leading zero bytes. */
const unsignedOf = (value) => { const hex = value.toString(16); return Buffer.from(hex.length % 2 === 0 ? hex : '0' + hex, 'hex'); };

/** The CBOR head of a byte string of the given length. */
const bstrHead = (length) => length < 24 ? Buffer.from([ 0x40 + length ]) : length < 256 ? Buffer.from([ 0x58, length ]) : Buffer.from([ 0x59, length >> 8, length & 0xff ]);

const RSA_HASHES = { RS256: 'sha256', RS384: 'sha384', RS512: 'sha512', PS256: 'sha256', PS384: 'sha384', PS512: 'sha512' };
const HASH_LENGTHS = { sha256: 32, sha384: 48, sha512: 64 };

/** MGF1 (RFC 8017, B.2.1) of the given hash. */
function mgf1(hash, seed, length) {
    const blocks = [];
    for (let counter = 0; Buffer.concat(blocks).length < length; counter++)
        blocks.push(createHash(hash).update(seed).update(Buffer.from([ counter >>> 24, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff ])).digest());
    return Buffer.concat(blocks).subarray(0, length);
}

/** EMSA-PSS-ENCODE (RFC 8017, 9.1.1) of a message with the given salt, for a modulus of the given width in bits. */
function emsaPss(hash, message, salt, modulusBits) {
    const emBits  = modulusBits - 1;
    const emLen   = Math.ceil(emBits / 8);
    const hLen    = HASH_LENGTHS[hash];
    const mHash   = createHash(hash).update(message).digest();
    const H       = createHash(hash).update(Buffer.concat([ Buffer.alloc(8), mHash, salt ])).digest();
    const DB      = Buffer.concat([ Buffer.alloc(emLen - salt.length - hLen - 2), Buffer.from([ 0x01 ]), salt ]);
    const mask    = mgf1(hash, H, emLen - hLen - 1);
    const masked  = Buffer.from(DB.map((byte, index) => byte ^ mask[index]));
    masked[0]    &= 0xff >> (8 * emLen - emBits);
    return Buffer.concat([ masked, H, Buffer.from([ 0xbc ]) ]);
}

/**
 * An RSA key of a seed and a width in bits (65537 its public exponent, two primes of half the width, each with its two
 * top bits set, drawn of SHAKE256 of the seed and checked by node:crypto), its COSE key (RSA: {1: 3, -1: n, -2: e}), and
 * its signatures: RSASSA-PKCS1-v1_5, and RSASSA-PSS with MGF1 of the same hash and a salt of zero bytes as long as the
 * hash, as WWCP_POI3 signs deterministically (SPECIFICATION.md section 4), or of the given salt length.
 */
function rsa(algorithm, seedHex, bits = 2048) {
    const hash = RSA_HASHES[algorithm] ?? fail(`no RSA algorithm ${algorithm}`);
    const e    = 65537n;
    const primeOf = (label) => {
        for (let counter = 0; ; counter++) {
            const bytes = createHash('shake256', { outputLength: bits / 16 }).update(Buffer.from(seedHex, 'hex')).update(`RSA ${bits} ${label} ${counter}`).digest();
            bytes[0] |= 0xc0;
            bytes[bytes.length - 1] |= 0x01;
            const candidate = bigintOf(bytes);
            if (candidate % e !== 1n && checkPrimeSync(candidate, { checks: 64 }))
                return candidate;
        }
    };
    const p = primeOf('p'), q = primeOf('q');
    const n = p * q;
    if (n.toString(2).length !== bits)
        fail(`RSA: a modulus of ${n.toString(2).length} bits, not ${bits}`);
    const d    = inverseOf(e, (p - 1n) * (q - 1n));
    const url  = (value) => unsignedOf(value).toString('base64url');
    const key  = createPrivateKey({ key: { kty: 'RSA', n: url(n), e: url(e), d: url(d), p: url(p), q: url(q), dp: url(d % (p - 1n)), dq: url(d % (q - 1n)), qi: url(inverseOf(q, p)) }, format: 'jwk' });
    const nB   = unsignedOf(n), eB = unsignedOf(e);
    const pss  = (text, saltLength) => privateEncrypt({ key, padding: constants.RSA_NO_PADDING }, emsaPss(hash, utf8(text), Buffer.alloc(saltLength), bits)).toString('base64');
    return {
        coseKey:  Buffer.concat([ Buffer.from('a30103', 'hex'), Buffer.from([ 0x20 ]), bstrHead(nB.length), nB, Buffer.from([ 0x21 ]), bstrHead(eB.length), eB ]).toString('base64'),
        sign:     algorithm.startsWith('RS') ? (text) => sign(hash, utf8(text), { key, padding: constants.RSA_PKCS1_PADDING }).toString('base64')
                                             : (text) => pss(text, HASH_LENGTHS[hash]),
        signPss:  pss,
    };
}


// ---- ML-DSA-44-Ed25519, the composite MLDSA44-Ed25519-SHA512 of RFC 10073, as SPECIFICATION.md section 4 has it -----

const COMPOSITE = { cose: -58, label: 'COMPSIG-MLDSA44-Ed25519-SHA512', prefix: 'CompositeAlgorithmSignatures2025', mldsaPublicKey: 1312, mldsaSignature: 2420 };

/** The message representative both components sign (RFC 10073, 2.2): Prefix || Label || len(ctx) = 0 || SHA-512(M). */
const compositeRepresentative = (text) => Buffer.concat([ utf8(COMPOSITE.prefix), utf8(COMPOSITE.label), Buffer.from([ 0 ]), createHash('sha512').update(utf8(text)).digest() ]);

/**
 * A composite key of a 64 byte seed: the ML-DSA-44 seed, then the Ed25519 one. Its COSE key (AKP: {1: 7, 3: -58,
 * -1: the ML-DSA-44 public key || the Ed25519 one}) and its signatures, ML-DSA-44 || Ed25519, both of the message
 * representative, ML-DSA-44 with the label as its context: hedged as node:crypto signs ML-DSA.
 */
function mlDsa44Ed25519(seedHex) {
    const seed   = Buffer.from(seedHex, 'hex');
    if (seed.length !== 64)
        fail('ML-DSA-44-Ed25519: a seed of 64 bytes');
    const mldsa  = createPrivateKey({ key: Buffer.concat([ Buffer.from('3034020100300b0609608648016503040311' + '04228020', 'hex'), seed.subarray(0, 32) ]), format: 'der', type: 'pkcs8' });
    const ed     = createPrivateKey({ key: Buffer.concat([ Buffer.from('302e020100300506032b657004220420', 'hex'), seed.subarray(32) ]), format: 'der', type: 'pkcs8' });
    const pub    = Buffer.concat([ createPublicKey(mldsa).export({ format: 'der', type: 'spki' }).subarray(-COMPOSITE.mldsaPublicKey),
                                   createPublicKey(ed).export({ format: 'der', type: 'spki' }).subarray(12) ]);
    const head   = Buffer.from([ 0xa3, 0x01, 0x07, 0x03, 0x38, -1 - COMPOSITE.cose, 0x20, 0x59, pub.length >> 8, pub.length & 0xff ]);
    const parts  = (text) => {
        const representative = compositeRepresentative(text);
        return [ sign(null, representative, { key: mldsa, context: utf8(COMPOSITE.label) }), sign(null, representative, ed) ];
    };
    return {
        coseKey:  Buffer.concat([ head, pub ]).toString('base64'),
        sign:     (text) => Buffer.concat(parts(text)).toString('base64'),
        parts,
    };
}


// ---- Verifying with a COSE key (RFC 9052): EC2 of P-256, P-384 and P-521, OKP of Ed25519 and Ed448, AKP of ML-DSA ----

/**
 * The SubjectPublicKeyInfo (RFC 9881) of an ML-DSA public key: the DER head of each parameter set, its OID
 * 2.16.840.1.101.3.4.3.17 to 19, and the key as its BIT STRING, by its COSE algorithm (-48 to -50).
 */
const ML_DSA_SPKI = {
    [-48]: '30820532300b06096086480165030403110382052100',
    [-49]: '308207b2300b0609608648016503040312038207a100',
    [-50]: '30820a32300b060960864801650304031303820a2100',
};

/** The public key of a COSE key in Base64 for node:crypto, or undefined for a kind node:crypto does not verify here. */
function nodeKeyOf(coseKey) {
    const map   = decodeCbor(Buffer.from(coseKey, 'base64'));
    const url   = (bytes) => Buffer.from(bytes).toString('base64url');
    if (map[1] === 7 && map[3] === COMPOSITE.cose)
        return map[-1].length !== COMPOSITE.mldsaPublicKey + 32 ? undefined
             : { composite: true,
                 mldsa: createPublicKey({ key: Buffer.concat([ Buffer.from(ML_DSA_SPKI[-48], 'hex'), map[-1].subarray(0, COMPOSITE.mldsaPublicKey) ]), format: 'der', type: 'spki' }),
                 ed:    createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: url(map[-1].subarray(COMPOSITE.mldsaPublicKey)) }, format: 'jwk' }) };
    if (map[1] === 7)
        return ML_DSA_SPKI[map[3]] === undefined ? undefined : createPublicKey({ key: Buffer.concat([ Buffer.from(ML_DSA_SPKI[map[3]], 'hex'), map[-1] ]), format: 'der', type: 'spki' });
    if (map[1] === 3)
        return createPublicKey({ key: { kty: 'RSA', n: url(map[-1]), e: url(map[-2]) }, format: 'jwk' });
    const jwk   = map[1] === 2 ? { kty: 'EC',  crv: { 1: 'P-256', 2: 'P-384', 3: 'P-521' }[map[-1]], x: url(map[-2]), y: url(map[-3]) }
                : map[1] === 1 ? { kty: 'OKP', crv: { 6: 'Ed25519', 7: 'Ed448' }[map[-1]],           x: url(map[-2]) }
                :                undefined;
    return jwk === undefined || jwk.crv === undefined ? undefined : createPublicKey({ key: jwk, format: 'jwk' });
}

/** Whether a signature value verifies with a COSE key, or undefined where node:crypto does not verify its algorithm. */
function verifiesWith(algorithm, coseKey, text, valueBase64) {
    const key   = nodeKeyOf(coseKey);
    if (algorithm === 'ML-DSA-44-Ed25519') {
        if (key?.composite !== true)
            return key === undefined ? undefined : false;
        const value = Buffer.from(valueBase64, 'base64');
        if (value.length !== COMPOSITE.mldsaSignature + 64)
            return false;
        const representative = compositeRepresentative(text);
        // Valid only where both components are (RFC 10073, 3.3).
        return verify(null, representative, { key: key.mldsa, context: utf8(COMPOSITE.label) }, value.subarray(0, COMPOSITE.mldsaSignature)) &&
               verify(null, representative, key.ed, value.subarray(COMPOSITE.mldsaSignature));
    }
    if (key?.composite === true)
        return false;
    if (RSA_HASHES[algorithm] !== undefined) {
        if (key === undefined || key.asymmetricKeyType !== 'rsa')
            return key === undefined ? undefined : false;
        // At least 2048 bits (RFC 8230, 6.1); PSS of MGF1 of its hash and a salt as long as it (SPECIFICATION.md section 4).
        if (key.asymmetricKeyDetails.modulusLength < 2048)
            return false;
        const hash = RSA_HASHES[algorithm];
        return verify(hash, utf8(text), algorithm.startsWith('RS') ? { key, padding: constants.RSA_PKCS1_PADDING }
                                                                     : { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: HASH_LENGTHS[hash] },
                      Buffer.from(valueBase64, 'base64'));
    }
    if (key?.asymmetricKeyType === 'rsa')
        return false;
    const hash  = { ES256: 'sha256', ES384: 'sha384', ES512: 'sha512' }[algorithm];
    if (key === undefined || (hash === undefined && ![ 'Ed25519', 'Ed448', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87' ].includes(algorithm)))
        return undefined;
    return hash === undefined ? verify(null, utf8(text), key, Buffer.from(valueBase64, 'base64'))
                              : verify(hash, utf8(text), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(valueBase64, 'base64'));
}


// ---- Base45 (RFC 9285) and the CBOR this script needs to read: trust anchors, COSE keys -----------------------------

const BASE45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

function fromBase45(text) {
    const bytes = [];
    for (let i = 0; i < text.length; i += 3) {
        const chunk  = [ ...text.slice(i, i + 3) ].map(c => { const v = BASE45.indexOf(c); if (v < 0) fail(`no Base45: ${c}`); return v; });
        const value  = chunk.reduce((sum, digit, index) => sum + digit * 45 ** index, 0);
        if (chunk.length === 3) bytes.push(value >> 8, value & 0xff);
        else                    bytes.push(value);
    }
    return Buffer.from(bytes);
}

function decodeCbor(bytes) {
    let offset = 0;
    const read = () => {
        const initial = bytes[offset++], major = initial >> 5, info = initial & 0x1f;
        let length = info;
        if      (info === 24) length = bytes[offset++];
        else if (info === 25) { length = bytes.readUInt16BE(offset); offset += 2; }
        else if (info === 26) { length = bytes.readUInt32BE(offset); offset += 4; }
        else if (info  >  26) fail('CBOR of a trust anchor or a COSE key: no 64 bit lengths or indefinite lengths expected');
        switch (major) {
            case 0: return length;
            case 1: return -1 - length;
            case 2: { const value = bytes.subarray(offset, offset + length); offset += length; return value; }
            case 3: { const value = bytes.subarray(offset, offset + length).toString('utf8'); offset += length; return value; }
            case 4: return Array.from({ length }, read);
            case 5: { const map = {}; for (let i = 0; i < length; i++) { const key = read(); map[key] = read(); } return map; }
            default: fail(`CBOR of a trust anchor or a COSE key: major type ${major} not expected`);
        }
    };
    const value = read();
    if (offset !== bytes.length)
        fail('CBOR of a trust anchor or a COSE key: bytes after the data item');
    return value;
}


export {
    sha256, sha512, utf8,
    ed25519, coseKeyOf, ed25519Verify, ed448,
    P256, modulo, bytesOf, bigintOf, inverse, p256Add, p256Times, rfc6979, es256Of, es256, ML_DSA, mlDsa,
    RSA_HASHES, HASH_LENGTHS, emsaPss, rsa, COMPOSITE, compositeRepresentative, mlDsa44Ed25519,
    ML_DSA_SPKI, nodeKeyOf, verifiesWith,
    BASE45, fromBase45, decodeCbor,
};
