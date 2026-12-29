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

// The keys of a meter (SPECIFICATION.md 14.1), what a verifier refuses of them: the Base64, the DER of a
// SubjectPublicKeyInfo, its algorithm, curve and point, the CBOR and the parameters of a COSE_Key, its identification, and
// the certificates given along with it. The document (chargy/POIPrices/refused-meter-keys.json) is the station proof of
// the session, its meter given all of these keys at once and attested again (proof): a request names one of them by its
// identification, its control another one, so the identification asked for is all they differ in. What concerns the meter
// itself, or a key without an identification, is a proof of its own (proofs). Every key is public test material.

import { CSHARP, SPEC, TYPESCRIPT, deviation, fail } from '../lib/config.mjs';
import { sha256 } from '../lib/crypto.mjs';
import { cborHead } from '../lib/encoding.mjs';
import { CURVES, EXTENSIONS, KEY_USAGE, NULL, certificate, ecdsaSigner, ed25519Signer, mlDsa65Signer, oid, seq, tlv, utcTime } from '../lib/x509.mjs';
import { createPrivateKey, createPublicKey } from 'node:crypto';

const FILE = 'POIPrices/refused-meter-keys.json';

const STATION_PATH = '/roamingNetwork/chargingStationOperators/0/chargingPools/0/chargingStations/@leaves/0/@entity';

const FROM = '2026-01-01T00:00:00.000Z', UNTIL = '2028-01-01T00:00:00.000Z', CA_UNTIL = '2030-01-01T00:00:00.000Z';
const ROOT = 'POI Test Root CA', METER = 'CHARGY-POI-METER-001';

const EC_PUBLIC_KEY = '1.2.840.10045.2.1', P256 = CURVES['P-256'], ED25519 = '1.3.101.112', ED448 = '1.3.101.113', ML_DSA_65 = '2.16.840.1.101.3.4.3.18';


// ---- Public keys ----------------------------------------------------------------------------------------------------

const bitString = (bytes, pad = 0) => tlv(0x03, Buffer.of(pad), bytes);
const spkiOf    = (algorithm, key, pad = 0) => seq(seq(...algorithm), bitString(key, pad));
const keyOf     = (spki, length) => Buffer.from(spki.subarray(-length));
const bigOf     = (bytes) => BigInt('0x' + bytes.toString('hex'));
const bytes32   = (value) => Buffer.from(value.toString(16).padStart(64, '0'), 'hex');

const modPow = (base, exponent, modulus) => {
    let result = 1n;
    for (let b = base % modulus, e = exponent; e > 0n; e >>= 1n, b = b * b % modulus)
        if (e & 1n) result = result * b % modulus;
    return result;
};

/** The y of a point of P-256 of the given x, or undefined where no point has it. */
function yOfP256(x) {
    const right = (x * x * x + P256.a * x + 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn) % P256.p;
    const y     = modPow(right, (P256.p + 1n) / 4n, P256.p);
    return y * y % P256.p === right ? y : undefined;
}

/** A CBOR map of the given pairs in their order: integer or text labels, integers, booleans, texts, arrays and byte strings. */
function cborMap(...pairs) {
    const item = (value) => Buffer.isBuffer(value)            ? Buffer.concat([ cborHead(2, value.length), value ])
                          : typeof value === 'boolean'        ? Buffer.of(value ? 0xf5 : 0xf4)
                          : typeof value === 'string'         ? Buffer.concat([ cborHead(3, value.length), Buffer.from(value, 'utf8') ])
                          : Array.isArray(value)              ? Buffer.concat([ cborHead(4, value.length), ...value.map(item) ])
                          : value < 0                         ? cborHead(1, -1 - value)
                          :                                     cborHead(0, value);
    return Buffer.concat([ cborHead(5, pairs.length), ...pairs.flat().map(item) ]);
}


/** The document: the proof of the session with the keys below, and the proofs of other meters. */
function refusedMeterKeyDocument({ baseSessionProof, reattestAt, evseMeterOf, stationEntityOf, generatedAt }) {

    const keys = [], controls = {};
    const root = ed25519Signer(185);
    let   count = 0, serial = 200;
    const edKey   = () => { const key = ed25519Signer(Buffer.from(sha256(Buffer.from(`POI Test Ed25519 meter ${++count}, a public test key`, 'utf8')), 'hex')); return { ...key, raw: keyOf(key.spki, 32) }; };
    const ecKey   = (label) => { const key = ecdsaSigner('P-256', `POI Test ${label}, a public test key`); return { ...key, raw: keyOf(key.spki, 64), x: keyOf(key.spki, 64).subarray(0, 32), y: keyOf(key.spki, 32) }; };
    const add     = (name, bytes, { id = sha256(bytes), text = bytes.toString('base64'), format = 'spki-der', canonicalId = id, algorithm, ...more } = {}) => {
        if (controls[name] !== undefined || keys.some(key => key['@id'] === id))
            fail(`${FILE}: the key '${name}' is not the only one of its name and identification`);
        keys.push({ '@id': id, key: text, ...more });
        controls[name] = { id, format, ...(algorithm === undefined ? {} : { canonicalId, algorithm }) };
        return id;
    };
    const cose    = (name, bytes, more = {}) => add(name, bytes, { format: 'cose-key', ...more });
    const okp     = (raw) => cborMap([ 1, 1 ], [ -1, 6 ], [ -2, raw ]);
    const ec2     = (x, y) => cborMap([ 1, 2 ], [ -1, 1 ], [ -2, x ], [ -3, y ]);
    const thumbOf = (bytes) => sha256(bytes);

    // SubjectPublicKeyInfo: the keys taken
    const ed      = edKey(), p256 = ecKey('P-256 meter');
    const mlDsa   = mlDsa65Signer(sha256(Buffer.from('POI Test ML-DSA-65 meter, a public test key', 'utf8')), new Map());
    const mlRaw   = keyOf(mlDsa.spki, 1952);
    const ed448   = createPublicKey(createPrivateKey({ key: Buffer.concat([ Buffer.from('3047020100300506032b6571043b0439', 'hex'), Buffer.alloc(57, 1) ]), format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });
    add('ed25519', ed.spki,    { canonicalId: thumbOf(okp(ed.raw)), algorithm: 'EdDSA-Ed25519' });
    add('p256',    p256.spki,  { canonicalId: thumbOf(ec2(p256.x, p256.y)), algorithm: 'ECDSA-secp256r1' });
    add('mldsa65', mlDsa.spki, { canonicalId: thumbOf(cborMap([ 1, 7 ], [ 3, -49 ], [ -1, mlRaw ])), algorithm: 'ML-DSA-65' });
    add('ed448',   ed448,      { canonicalId: thumbOf(cborMap([ 1, 1 ], [ -1, 7 ], [ -2, keyOf(ed448, 57) ])), algorithm: 'EdDSA-Ed448' });

    // Its Base64
    const base64 = (name, change) => { const { spki } = edKey(); add(name, spki, { text: change(spki.toString('base64')) }); };
    base64('base64-empty',      () => '');
    base64('base64-blank',      () => ' ');
    base64('base64-pad-bits',   (text) => text.replace(/(.)=$/, (_, last) => String.fromCharCode(last.charCodeAt(0) + 1) + '='));
    base64('base64-unpadded',   (text) => text.replace(/=+$/, ''));
    base64('base64-line-break', (text) => text.slice(0, 32) + '\n' + text.slice(32));
    {
        let key = edKey();
        while (!/[+/]/.test(key.spki.toString('base64'))) key = edKey();
        add('base64-url', key.spki, { text: key.spki.toString('base64').replaceAll('+', '-').replaceAll('/', '_') });
    }

    // Its DER
    const der = (name, change) => { const { raw, spki } = edKey(); add(name, change(raw, spki)); };
    der('der-empty-sequence',      () => seq());
    der('der-integer',             () => Buffer.of(0x02, 0x01, 0x05));
    der('der-truncated',           (raw, spki) => spki.subarray(0, -1));
    der('der-trailing',            (raw, spki) => Buffer.concat([ spki, Buffer.of(0x00) ]));
    der('der-long-length',         (raw, spki) => Buffer.concat([ Buffer.of(0x30, 0x81, spki[1]), spki.subarray(2) ]));
    der('der-pad-bits',            (raw)       => spkiOf([ oid(ED25519) ], Buffer.concat([ raw, Buffer.of(0x00) ]), 1));
    der('der-three-elements',      (raw)       => seq(seq(oid(ED25519)), bitString(raw), NULL));
    der('der-octet-string',        (raw)       => seq(seq(oid(ED25519)), tlv(0x04, raw)));
    der('der-three-parameters',    (raw)       => spkiOf([ oid(ED25519), NULL, NULL ], raw));

    // Its algorithm, curve and point
    const ecPoint = (name, point, algorithm = [ oid(EC_PUBLIC_KEY), oid(P256.oid) ]) => add(name, spkiOf(algorithm, point));
    const pointOf = (key) => Buffer.concat([ Buffer.of(0x04), key.raw ]);
    ecPoint('ec-no-curve',         pointOf(ecKey('no curve')), [ oid(EC_PUBLIC_KEY) ]);
    ecPoint('ec-null-curve',       pointOf(ecKey('null curve')), [ oid(EC_PUBLIC_KEY), NULL ]);
    ecPoint('ec-explicit-curve',   pointOf(ecKey('explicit curve')), [ oid(EC_PUBLIC_KEY), seq(Buffer.of(0x02, 0x01, 0x01)) ]);
    ecPoint('ec-brainpoolP224r1',  Buffer.concat([ Buffer.of(0x04), Buffer.alloc(56, 1) ]), [ oid(EC_PUBLIC_KEY), oid('1.3.36.3.3.2.8.1.1.5') ]);
    ecPoint('ec-sm2',              pointOf(ecKey('SM2')), [ oid(EC_PUBLIC_KEY), oid('1.2.156.10197.1.301') ]);
    {
        const off = Buffer.from(pointOf(ecKey('off the curve'))); off[64] ^= 1;
        ecPoint('ec-off-curve',    off);
        const hybrid = ecKey('hybrid');
        ecPoint('ec-hybrid',       Buffer.concat([ Buffer.of(0x06 + (hybrid.y[31] & 1)), hybrid.raw ]));
        ecPoint('ec-infinity',     Buffer.of(0x00));
        ecPoint('ec-short',        pointOf(ecKey('short')).subarray(0, -1));
        ecPoint('ec-empty',        Buffer.alloc(0));
        let x = 1n; while (yOfP256(x) !== undefined) x++;
        ecPoint('ec-compressed-off-curve', Buffer.concat([ Buffer.of(0x02), bytes32(x) ]));
        x = 1n; while (yOfP256(x) === undefined) x++;
        ecPoint('ec-x-reduced',    Buffer.concat([ Buffer.of(0x04), bytes32(x), bytes32(yOfP256(x)) ]));
        ecPoint('ec-x-not-reduced', Buffer.concat([ Buffer.of(0x04), bytes32(x + P256.p), bytes32(yOfP256(x)) ]));
        Object.assign(controls['ec-x-reduced'], { canonicalId: thumbOf(ec2(bytes32(x), bytes32(yOfP256(x)))), algorithm: 'ECDSA-secp256r1' });
    }
    const edwards = (name, raw, algorithm = [ oid(ED25519) ]) => add(name, spkiOf(algorithm, raw));
    const little  = (value) => Buffer.from(bytes32(value)).reverse();
    const P25519  = 2n ** 255n - 19n;
    edwards('ed25519-null',          edKey().raw, [ oid(ED25519), NULL ]);
    edwards('ed25519-31-bytes',      edKey().raw.subarray(0, 31));
    edwards('ed25519-neutral',       little(1n));
    edwards('ed25519-order-2',       little(P25519 - 1n));
    edwards('ed25519-order-4',       little(0n));
    edwards('ed25519-order-8',       Buffer.from('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'hex'));
    edwards('ed25519-y-not-reduced', little(P25519 + 3n));
    edwards('ed25519-off-curve',     little(2n));
    edwards('ed448-56-bytes',        Buffer.from(keyOf(ed448, 57).subarray(0, 56)), [ oid(ED448) ]);
    {
        const high = keyOf(ed448, 57); high[56] |= 0x01;
        edwards('ed448-last-byte',   high, [ oid(ED448) ]);
    }
    add('mldsa65-null',      spkiOf([ oid(ML_DSA_65), NULL ], mlRaw));
    add('mldsa65-short',     spkiOf([ oid(ML_DSA_65) ], mlRaw.subarray(0, -1)));
    add('x25519',            spkiOf([ oid('1.3.101.110') ], edKey().raw));

    // Its identification
    add('id-uppercase',      ed.spki, { id: sha256(ed.spki).toUpperCase() });
    add('id-thumbprint',     ed.spki, { id: thumbOf(okp(ed.raw)) });

    // COSE_Key: the keys taken
    const coseEd = edKey(), coseEC = ecKey('P-256 COSE meter'), minimalEC = ec2(coseEC.x, coseEC.y);
    const mlDsa2 = keyOf(mlDsa65Signer(sha256(Buffer.from('POI Test ML-DSA-65 COSE meter, a public test key', 'utf8')), new Map()).spki, 1952);
    cose('cose-ed25519',     okp(coseEd.raw), { algorithm: 'EdDSA-Ed25519' });
    cose('cose-p256',        minimalEC, { algorithm: 'ECDSA-secp256r1' });
    cose('cose-mldsa65',     cborMap([ 1, 7 ], [ 3, -49 ], [ -1, mlDsa2 ]), { algorithm: 'ML-DSA-65' });
    {
        const more = ecKey('P-256 COSE meter of more parameters');
        cose('cose-more-parameters', cborMap([ 1, 2 ], [ 2, Buffer.from('meter', 'utf8') ], [ 3, -7 ], [ 4, [ 2 ] ], [ -1, 1 ], [ -2, more.x ], [ -3, more.y ]),
             { id: thumbOf(ec2(more.x, more.y)), algorithm: 'ECDSA-secp256r1' });
    }

    // Its CBOR and its parameters
    const ecOf = (label) => ecKey(`COSE ${label}`), D = Buffer.alloc(32, 0xaa);
    cose('cose-array',            Buffer.from('820102', 'hex'));
    cose('cose-label-twice',      cborMap([ 1, 1 ], [ -1, 6 ], [ -1, 6 ], [ -2, edKey().raw ]));
    cose('cose-no-key-type',      cborMap([ -1, 6 ], [ -2, edKey().raw ]));
    cose('cose-text-key-type',    cborMap([ 1, 'OKP' ], [ -1, 6 ], [ -2, edKey().raw ]));
    cose('cose-rsa',              cborMap([ 1, 3 ], [ -1, Buffer.alloc(256, 0xc1) ], [ -2, Buffer.of(1, 0, 1) ]));
    cose('cose-symmetric',        cborMap([ 1, 4 ], [ -1, Buffer.alloc(32, 0x11) ]));
    cose('cose-key-type-99',      cborMap([ 1, 99 ]));
    cose('cose-okp-private',      (({ raw }) => cborMap([ 1, 1 ], [ -1, 6 ], [ -2, raw ], [ -4, D ]))(edKey()));
    cose('cose-ec2-private',      (({ x, y }) => cborMap([ 1, 2 ], [ -1, 1 ], [ -2, x ], [ -3, y ], [ -4, D ]))(ecOf('private')));
    cose('cose-akp-private',      cborMap([ 1, 7 ], [ 3, -49 ], [ -1, mlDsa2 ], [ -2, D ]));
    cose('cose-ec2-no-curve',     (({ x, y }) => cborMap([ 1, 2 ], [ -2, x ], [ -3, y ]))(ecOf('no curve')));
    cose('cose-ec2-ed25519',      (({ x, y }) => cborMap([ 1, 2 ], [ -1, 6 ], [ -2, x ], [ -3, y ]))(ecOf('Ed25519')));
    cose('cose-ec2-no-y',         (({ x }) => cborMap([ 1, 2 ], [ -1, 1 ], [ -2, x ]))(ecOf('no y')));
    cose('cose-ec2-sign-bit',     (({ x, y }) => cborMap([ 1, 2 ], [ -1, 1 ], [ -2, x ], [ -3, (y[31] & 1) === 1 ]))(ecOf('sign bit')));
    {
        const { x, y } = ecOf('sign bit identified by its thumbprint');
        cose('cose-ec2-sign-bit-thumbprint', cborMap([ 1, 2 ], [ -1, 1 ], [ -2, x ], [ -3, (y[31] & 1) === 1 ]), { id: thumbOf(ec2(x, y)) });
        const short = ecOf('short');
        cose('cose-ec2-short-x',  ec2(short.x.subarray(1), short.y));
        const off = ecOf('off the curve'), wrong = Buffer.from(off.y); wrong[31] ^= 1;
        cose('cose-ec2-off-curve', ec2(off.x, wrong));
    }
    cose('cose-okp-y',            (({ raw }) => cborMap([ 1, 1 ], [ -1, 6 ], [ -2, raw ], [ -3, raw ]))(edKey()));
    cose('cose-okp-no-x',         cborMap([ 1, 1 ], [ -1, 6 ]));
    cose('cose-okp-no-curve',     cborMap([ 1, 1 ], [ -2, edKey().raw ]));
    cose('cose-okp-x25519',       cborMap([ 1, 1 ], [ -1, 4 ], [ -2, edKey().raw ]));
    cose('cose-okp-31-bytes',     okp(edKey().raw.subarray(0, 31)));
    cose('cose-okp-neutral',      okp(little(1n)));
    cose('cose-akp-no-algorithm', cborMap([ 1, 7 ], [ -1, mlDsa2 ]));
    cose('cose-akp-es256',        cborMap([ 1, 7 ], [ 3, -7 ], [ -1, mlDsa2 ]));
    cose('cose-akp-no-pub',       cborMap([ 1, 7 ], [ 3, -49 ]));
    cose('cose-akp-short',        cborMap([ 1, 7 ], [ 3, -49 ], [ -1, mlDsa2.subarray(1) ]));
    {
        const { raw } = edKey(), other = edKey().raw;
        cose('cose-unordered',    cborMap([ -2, raw ], [ -1, 6 ], [ 1, 1 ]), { id: thumbOf(okp(raw)) });
        cose('cose-long-integer', Buffer.concat([ Buffer.from('a3011801200621', 'hex'), cborHead(2, 32), other ]), { id: thumbOf(okp(other)) });
        cose('cose-indefinite',   (({ raw: of }) => Buffer.concat([ Buffer.of(0xbf), okp(of).subarray(1), Buffer.of(0xff) ]))(edKey()));
        const { x, y } = ecOf('identified by the SHA-256 of its bytes');
        cose('cose-id-of-its-bytes', cborMap([ 1, 2 ], [ 3, -7 ], [ -1, 1 ], [ -2, x ], [ -3, y ]));
    }

    // Certificates: a leaf of a key of its own for each, issued by the root
    const LEAF    = [ EXTENSIONS.basicConstraints({ cA: false }), EXTENSIONS.keyUsage(KEY_USAGE.LEAF) ];
    const caOf    = (options = {}) => certificate({ serial: serial++, issuer: ROOT, subject: ROOT, notBefore: FROM, notAfter: CA_UNTIL, spki: root.spki, signer: root,
                                                    extensions: [ EXTENSIONS.basicConstraints({ cA: true }), EXTENSIONS.keyUsage(KEY_USAGE.CA) ], ...options });
    const leafOf  = (key, options = {}) => certificate({ serial: serial++, issuer: ROOT, subject: METER, notBefore: FROM, notAfter: UNTIL, spki: key.spki, signer: root, extensions: LEAF, ...options });
    const rootCA  = caOf();
    const chained = (name, chainOf, more = {}) => { const key = edKey(); return add(name, key.spki, { canonicalId: thumbOf(okp(key.raw)), algorithm: 'EdDSA-Ed25519', certificateChain: chainOf(key), ...more }); };
    const leaf    = (name, options) => chained(name, key => [ leafOf(key, options), rootCA ]);
    const extended = (name, ...extensions) => leaf(name, { extensions, rawX509: true });
    const basic   = (hex) => EXTENSIONS.raw('2.5.29.19', true, Buffer.from(hex, 'hex'));
    const usage   = (hex) => EXTENSIONS.raw('2.5.29.15', true, Buffer.from(hex, 'hex'));
    const changed = (text, change) => change(Buffer.from(text, 'base64')).toString('base64');
    const utc     = (text) => tlv(0x17, Buffer.from(text, 'ascii'));

    chained('chain-valid',            key => [ leafOf(key), rootCA ]);
    chained('chain-empty',            () => []);
    chained('chain-null',             () => null);
    chained('chain-text',             key => leafOf(key));
    chained('chain-number',           key => [ leafOf(key), 5 ]);
    chained('chain-unpadded',         key => [ [ METER, `${METER}.` ].map(subject => leafOf(key, { subject })).find(text => text.endsWith('=')).replace(/=+$/, ''), rootCA ]);
    chained('chain-empty-text',       () => [ '', rootCA ]);
    chained('chain-other-key',        () => [ leafOf(edKey()), rootCA ]);
    chained('chain-no-certificate',   () => [ seq(Buffer.of(0x02, 0x01, 0x05)).toString('base64'), rootCA ]);
    chained('chain-trailing',         key => [ changed(leafOf(key), bytes => Buffer.concat([ bytes, Buffer.of(0x00) ])), rootCA ]);
    chained('chain-truncated',        key => [ changed(leafOf(key), bytes => bytes.subarray(0, -1)), rootCA ]);
    chained('chain-unordered',        key => [ rootCA, leafOf(key) ]);
    chained('chain-signature',        key => [ changed(leafOf(key), bytes => { bytes[bytes.length - 1] ^= 1; return bytes; }), rootCA ]);
    chained('chain-other-issuer',     key => [ leafOf(key, { issuer: 'POI Test Other CA' }), rootCA ]);
    chained('chain-issuer-case',      key => [ leafOf(key, { issuer: 'poi  test ROOT ca' }), rootCA ]);
    chained('chain-issuer-no-basic',  key => [ leafOf(key), caOf({ extensions: [ EXTENSIONS.keyUsage(KEY_USAGE.CA) ] }) ]);
    chained('chain-issuer-crl-only',  key => [ leafOf(key), caOf({ extensions: [ EXTENSIONS.basicConstraints({ cA: true }), usage('03020102') ] }) ]);
    chained('chain-issuer-no-usage',  key => [ leafOf(key), caOf({ extensions: [ EXTENSIONS.basicConstraints({ cA: true }) ] }) ]);
    extended('leaf-no-basic',         EXTENSIONS.keyUsage(KEY_USAGE.LEAF));
    extended('leaf-no-usage',         EXTENSIONS.basicConstraints({ cA: false }));
    extended('leaf-usage-none',       EXTENSIONS.basicConstraints({ cA: false }), usage('030100'));
    extended('leaf-usage-octets',     EXTENSIONS.basicConstraints({ cA: false }), usage('04020780'));
    extended('leaf-usage-not-der',    EXTENSIONS.basicConstraints({ cA: false }), usage('0302078000'));
    extended('leaf-usage-empty',      EXTENSIONS.basicConstraints({ cA: false }), usage(''));
    extended('leaf-basic-false',      basic('3003010100'), EXTENSIONS.keyUsage(KEY_USAGE.LEAF));
    extended('leaf-basic-true-1',     basic('3003010101'), EXTENSIONS.keyUsage(KEY_USAGE.LEAF));
    extended('leaf-basic-null',       basic('0500'), EXTENSIONS.keyUsage(KEY_USAGE.LEAF));
    extended('leaf-basic-empty',      basic(''), EXTENSIONS.keyUsage(KEY_USAGE.LEAF));
    chained('ca-path-length-2-31',    key => [ leafOf(key), caOf({ extensions: [ basic('300a0101ff02050080000000'), EXTENSIONS.keyUsage(KEY_USAGE.CA) ], rawX509: true }) ]);
    chained('ca-path-length-2-31-1',  key => [ leafOf(key), caOf({ extensions: [ basic('30090101ff02047fffffff'), EXTENSIONS.keyUsage(KEY_USAGE.CA) ], rawX509: true }) ]);
    chained('ca-basic-three',         key => [ leafOf(key), caOf({ extensions: [ basic('30090101ff020101020101'), EXTENSIONS.keyUsage(KEY_USAGE.CA) ], rawX509: true }) ]);
    leaf('leaf-utc-without-seconds',  { validity: seq(utc('2601010000Z'), utc('2801010000Z')), rawX509: true });
    leaf('leaf-utc-offset',           { validity: seq(utc('260101000000+0100'), utc('280101000000+0100')), rawX509: true });
    leaf('leaf-month-13',             { validity: seq(utc('261301000000Z'), utc('280101000000Z')), rawX509: true });
    leaf('leaf-time-integer',         { validity: seq(Buffer.of(0x02, 0x01, 0x05), utc('280101000000Z')), rawX509: true });
    leaf('leaf-one-time',             { validity: seq(utc('260101000000Z')), rawX509: true });
    leaf('leaf-times-swapped',        { validity: seq(utcTime(UNTIL), utcTime(FROM)), rawX509: true });
    leaf('leaf-ends-now',             { notAfter: generatedAt });
    leaf('leaf-ended',                { notAfter: new Date(Date.parse(generatedAt) - 1000).toISOString() });
    leaf('leaf-begins-now',           { notBefore: generatedAt });
    leaf('leaf-begins-later',         { notBefore: new Date(Date.parse(generatedAt) + 1000).toISOString() });
    chained('leaf-only',              key => [ leafOf(key) ]);
    {
        const { x, y, spki } = ecKey('COSE with a certificate'), other = ecKey('COSE with a certificate of another key');
        cose('cose-chain-valid',      ec2(x, y), { algorithm: 'ECDSA-secp256r1', certificateChain: [ leafOf({ spki }), rootCA ] });
        cose('cose-chain-other-key',  ec2(other.x, other.y), { certificateChain: [ leafOf({ spki }), rootCA ] });
    }
    const trusted = {
        root:        rootCA,
        expired:     caOf({ notAfter: new Date(Date.parse(generatedAt) - 1000).toISOString() }),
        noUsage:     caOf({ extensions: [ EXTENSIONS.basicConstraints({ cA: true }), usage('03020102') ] }),
        trailing:    changed(rootCA, bytes => Buffer.concat([ bytes, Buffer.of(0x00) ])),
        noCertificate: seq(Buffer.of(0x02, 0x01, 0x05)).toString('base64'),
        otherName:   caOf({ issuer: 'POI Test Other CA', subject: 'POI Test Other CA' }),
    };

    const proofWith = (edit) => reattestAt(baseSessionProof, edit).proof;
    const [ key ]   = evseMeterOf(baseSessionProof).publicKeys;
    const SERIAL_2  = 'STATION-METER-02';
    const stationMeter = (id, more = {}) => ({ ...(id === undefined ? {} : { '@id': id }), role: 'station', serialNumber: SERIAL_2, signatureMethods: [ 'OCMF' ], publicKeys: [ key ], created: FROM, lastChange: FROM, ...more });
    const station   = (change) => proofWith(proof => Object.assign(stationEntityOf(proof), change));
    return {
        generatedAt,
        trusted,
        keys:   controls,
        proof:  proofWith(proof => { evseMeterOf(proof).publicKeys = keys; }),
        proofs: {
            session:              proofWith(() => {}),
            noMeter:              proofWith(proof => { delete stationEntityOf(proof).EVSEs[0].energyMeter; }),
            noSerialNumber:       proofWith(proof => { delete evseMeterOf(proof).serialNumber; }),
            noKeys:               proofWith(proof => { delete evseMeterOf(proof).publicKeys; }),
            keyTwice:             proofWith(proof => { evseMeterOf(proof).publicKeys = [ key, key ]; }),
            keyText:              proofWith(proof => { evseMeterOf(proof).publicKeys = [ key.key ]; }),
            keyWithoutId:         proofWith(proof => { evseMeterOf(proof).publicKeys = [ { key: key.key } ]; }),
            keyWithoutKey:        proofWith(proof => { evseMeterOf(proof).publicKeys = [ { '@id': key['@id'] } ]; }),
            keyOfNumber:          proofWith(proof => { evseMeterOf(proof).publicKeys = [ { '@id': key['@id'], key: 5 } ]; }),
            stationMeter:         station({ energyMeters: [ stationMeter('DE*POI*SM1') ] }),
            stationMetersAlike:   station({ energyMeters: [ stationMeter('DE*POI*SM1'), stationMeter('DE*POI*SM2') ] }),
            stationMeterWithoutId: station({ energyMeters: [ stationMeter(undefined) ] }),
            chargingStation:      station({ serialNumber: 'STATION-01', signatureMethods: [ 'OCMF' ], publicKeys: [ key ] }),
            chargingStationWithoutSerialNumber: station({ signatureMethods: [ 'OCMF' ], publicKeys: [ key ] }),
        },
    };

}


/** The vectors: each key refused beside one taken, of the same request but the identification of the key. */
function refusedMeterKeyVectors({ accept, refuse, ref, at, basis, trust, evse, serial, session }) {

    const { keys, trusted } = at(FILE, '');
    const B       = `${basis('Meter-key association', 'VerifiedMeterKeyBinding.cs')}; ${SPEC}, 14.1`;
    const named   = (name) => keys[name] ?? fail(`${FILE}: no key '${name}'`);
    const caseOf  = (name, request = {}) => ({ trust, proof: ref(FILE, '/proof'),
                                               request: { evseId: evse, meterSerialNumber: serial, keyFormat: named(name).format, keyId: named(name).id, ...request } });
    const said    = (reason) => typeof reason === 'string' ? { reason } : { reasons: { [CSHARP]: reason[0], [TYPESCRIPT]: reason[1] } };
    const deviant = (key) => key === undefined ? {} : deviation(key);

    const taken   = (name, description, { certificateTrust = 'none', request = {}, id = name, deviates } = {}) => accept({
        id: `meterKey-${id}`, kind: 'meterKey', basis: B, description, ...caseOf(name, request),
        result: { evseId: evse, chargingStationId: 'DE*POI*S1', meterSource: 'evse-meter', meterId: 'DE*POI*M1', meterSerialNumber: serial, signatureMethods: [ 'OCMF' ], signatureMethod: null,
                  certificateTrust, keyId: named(name).id, keyIdScheme: named(name).format === 'spki-der' ? 'sha256-spki' : 'sha256-cose-key-thumbprint', canonicalKeyId: named(name).canonicalId,
                  algorithm: named(name).algorithm, encodings: [ 'COSE_Key', 'CBOR', 'base64' ], association: 'current-snapshot' }, ...deviant(deviates) });
    const refused = (name, description, control, reason, { request = {}, deviates } = {}) => {
        if (named(name).format !== named(control).format)
            fail(`meterKey-refused-${name}: a key of another format than its control`);
        refuse({ id: `meterKey-refused-${name}`, kind: 'meterKey', basis: B, description, ...caseOf(name, request), control: caseOf(control, request), ...said(reason), changes: [ '/request/keyId' ], ...deviant(deviates) });
    };

    for (const [ name, description, options ] of TAKEN)
        taken(name, description, options);
    for (const [ beside, all ] of Object.entries(REFUSED))
        for (const [ name, description, reason, { control = beside, ...options } = {} ] of all)
            refused(name, description, control, reason, options);

    // ---- The CA certificates a caller trusts, given along with the request, of the certificate of the meter alone.
    const anchored = (...trustedCertificates) => ({ request: { keyFormat: 'spki-der', trustedCertificates } });
    taken('leaf-only', 'The certificate of the meter alone, issued by the one root the caller trusts.', { id: 'anchor-issuing', certificateTrust: 'ca-anchored', ...anchored(trusted.root) });
    taken('leaf-only', 'The certificate of the meter alone, issued by the second of two CA certificates the caller trusts.', { id: 'anchor-second', certificateTrust: 'ca-anchored', ...anchored(trusted.otherName, trusted.root) });
    const UNANCHORED = 'The measurement certificate chain does not terminate at a caller-trusted CA certificate!';
    for (const [ name, description, given, reason, changes = [ '/request/trustedCertificates/0' ] ] of [
        [ 'none',           'No CA certificate trusted, an empty list given.', [], 'Caller-trusted CA certificates must not be empty when supplied!', [ '/request/trustedCertificates/0' ] ],
        [ 'base64',         'A trusted CA certificate in no Base64.', [ '?' ], 'A caller-trusted CA certificate must be canonical Base64!' ],
        [ 'trailing',       'A trusted CA certificate and one byte after it.', [ trusted.trailing ], 'A caller-trusted CA certificate must be a single DER-encoded X.509 certificate!' ],
        [ 'no-certificate', 'A SEQUENCE of one INTEGER as a trusted CA certificate.', [ trusted.noCertificate ], 'Invalid caller-trusted CA certificate: ' ],
        [ 'expired',        'The trusted root ended one second before the evaluation.', [ trusted.expired ], UNANCHORED ],
        [ 'crl-only',       'The trusted root allows cRLSign, not keyCertSign.', [ trusted.noUsage ], UNANCHORED ],
        [ 'other-name',     'The trusted CA certificate of the key of the root, of another name.', [ trusted.otherName ], UNANCHORED ],
    ])
        refuse({ id: `meterKey-refused-anchor-${name}`, kind: 'meterKey', basis: B, description, ...caseOf('leaf-only', anchored(...given).request), control: caseOf('leaf-only', anchored(trusted.root).request), reason, changes });

    // ---- The meter itself, and its keys as a whole: proofs of their own.
    const meterOf = (name, request = {}) => ({ trust, proof: ref(FILE, `/proofs/${name}`), request: { evseId: evse, meterSerialNumber: serial, keyFormat: 'spki-der', ...request } });
    const METER_PATH = STATION_PATH + '/EVSEs/0/energyMeter', REATTESTED = [ '/commitId', '/attestations' ];
    const NO_TRIAL = 'Select exactly one explicitly identified meter key; no trial verification across keys!', OTHER_METER = 'The signed meter identity does not match the selected EVSE meter!',
          OTHER_STATION_METER = 'The signed meter identity does not match any energy meter of the charging station!', OTHER_STATION = 'The signed meter identity does not match the charging station!',
          NO_KEY = 'A measurement public key is a JSON object with an @id and a key!';
    const other   = (id, description, name, control, path, reason, request = {}) =>
        refuse({ id: `meterKey-refused-${id}`, kind: 'meterKey', basis: B, description, ...meterOf(name, request), control: meterOf(control, request), ...said(reason), changes: [ '/proof/pointer' ], documentChanges: [ path, ...REATTESTED ] });
    const asked   = (id, description, name, request, change, reason) =>
        refuse({ id: `meterKey-refused-${id}`, kind: 'meterKey', basis: B, description, ...meterOf(name, { ...request, ...change }), control: meterOf(name, request), ...said(reason), changes: Object.keys(change).map(key => `/request/${key}`) });

    other('no-meter',        'An EVSE without an energy meter.', 'noMeter', 'session', METER_PATH, 'The selected EVSE supplies no directly associated energy meter!');
    other('meter-without-serial-number', 'A meter without a serial number.', 'noSerialNumber', 'session', METER_PATH + '/serialNumber', OTHER_METER);
    other('meter-without-keys', 'A meter without keys.', 'noKeys', 'session', METER_PATH + '/publicKeys', NO_TRIAL);
    other('key-twice',       'A meter giving its one key twice.', 'keyTwice', 'session', METER_PATH + '/publicKeys/1', NO_TRIAL);
    other('key-twice-named', 'A meter giving its one key twice, asked for by its identification.', 'keyTwice', 'session', METER_PATH + '/publicKeys/1', NO_TRIAL, { keyId: session.meterKeyId });
    other('key-text',        'A key given as a text, not as an object.', 'keyText', 'session', METER_PATH + '/publicKeys/0', NO_KEY);
    other('key-without-id',  'A key without its identification.', 'keyWithoutId', 'session', METER_PATH + '/publicKeys/0/@id', NO_KEY);
    other('key-without-key', 'A key of an identification alone.', 'keyWithoutKey', 'session', METER_PATH + '/publicKeys/0/key', NO_KEY);
    other('key-of-number',   'A key of a number.', 'keyOfNumber', 'session', METER_PATH + '/publicKeys/0/key', NO_KEY);
    asked('serial-number-blank', 'A meter asked for by a blank serial number.', 'session', {}, { meterSerialNumber: ' ' }, OTHER_METER);
    asked('signature-method-blank', 'A blank signature method.', 'session', { signatureMethod: 'OCMF' }, { signatureMethod: '  ' }, 'The requested signature method must not be empty!');

    const ofStation = { meterSource: 'station-meter', meterSerialNumber: 'STATION-METER-02' };
    other('station-meters-alike', 'Two meters of the station of the same serial number, no identification asked for.', 'stationMetersAlike', 'stationMeter', STATION_PATH + '/energyMeters/1', 'Select exactly one explicitly identified station energy meter!', ofStation);
    other('station-meter-without-id', 'A meter of the station without an identification.', 'stationMeterWithoutId', 'stationMeter', STATION_PATH + '/energyMeters/0/@id', OTHER_STATION_METER, ofStation);
    asked('station-meter-other', 'One of two meters of the station of the same serial number asked for by the identification of a third.', 'stationMetersAlike', { ...ofStation, meterId: 'DE*POI*SM1' }, { meterId: 'DE*POI*SM3' }, OTHER_STATION_METER);
    asked('station-meter-serial-number', 'A meter of the station asked for by the serial number of none.', 'stationMeter', ofStation, { meterSerialNumber: 'STATION-METER-03' }, OTHER_STATION_METER);
    asked('station-meter-serial-number-blank', 'A meter of the station asked for by a blank serial number.', 'stationMeter', ofStation, { meterSerialNumber: ' ' }, OTHER_STATION_METER);

    const itself = { meterSource: 'charging-station', meterSerialNumber: 'STATION-01' };
    other('station-without-serial-number', 'A charging station signing its measurements itself, without a serial number.', 'chargingStationWithoutSerialNumber', 'chargingStation', STATION_PATH + '/serialNumber', OTHER_STATION, itself);
    asked('station-serial-number', 'A charging station signing its measurements itself, asked for by another serial number.', 'chargingStation', itself, { meterSerialNumber: 'STATION-02' }, OTHER_STATION);
    asked('station-serial-number-case', 'The same, its serial number in lower case: compared ordinally.', 'chargingStation', itself, { meterSerialNumber: 'station-01' }, OTHER_STATION);
    asked('station-id', 'A charging station signing its measurements itself, asked for by the identification of another station.', 'chargingStation', { ...itself, meterId: 'DE*POI*S1' }, { meterId: 'DE*POI*S2' }, OTHER_STATION);

}

const CHAINED = { certificateTrust: 'chain-verified' };
const COSE_INVALID = 'The measurement COSE key is invalid: ', NO_BASE64 = 'The key of a measurement public key must be canonical Base64!', NO_DER = 'A measurement SubjectPublicKeyInfo must be DER encoded, and nothing after it!',
      NO_POINT     = 'A measurement key needs a valid uncompressed or compressed secp256r1 point!', NO_ED25519 = 'Invalid Ed25519 measurement public key!', NO_ED448 = 'Invalid Ed448 measurement public key!',
      NO_CURVE     = 'An EC measurement SubjectPublicKeyInfo must name an elliptic curve OID!', OTHER_ID = 'The SHA-256 of the measurement SubjectPublicKeyInfo does not match its @id!',
      PRIVATE      = 'A public COSE measurement key without private parts is required!', NO_EC2 = 'Unsupported or malformed EC2 COSE measurement key curve or coordinate width!',
      NO_OKP       = 'Unsupported or malformed OKP COSE measurement key!', NO_AKP = 'Only public ML-DSA-44, ML-DSA-65 and ML-DSA-87 AKP COSE measurement keys are supported!',
      NO_THUMBPRINT = 'The COSE key must be deterministic and match its thumbprint!', CERTIFICATE = 'The certificate 1 of the measurement public key', NO_CHAIN = 'The certificateChain of a measurement public key must be a non-empty JSON array!',
      OTHER_KEY    = 'The first certificate of a measurement public key must be the one of the key!', NOT_ISSUED = 'The certificate 1 of a measurement public key is not validly issued by the CA certificate 2!',
      NO_SIGNATURES = 'The end-entity measurement certificate does not allow digital signatures!', NO_BASIC = 'has an invalid basicConstraints extension!', NOT_VALID = `${CERTIFICATE} is not valid at `;

/** The keys taken: the controls of the refusals, and what a verifier takes beside them. [ name, description, { certificateTrust } ] */
const TAKEN = [
    [ 'ed25519',              'An Ed25519 SubjectPublicKeyInfo, one of many keys of the meter, named by its identification.' ],
    [ 'p256',                 'A P-256 SubjectPublicKeyInfo of an uncompressed point, one of many keys of the meter.' ],
    [ 'mldsa65',              'An ML-DSA-65 SubjectPublicKeyInfo, one of many keys of the meter.' ],
    [ 'ed448',                'An Ed448 SubjectPublicKeyInfo.' ],
    [ 'ec-x-reduced',         'A point of P-256 of a small x: the control of meterKey-refused-ec-x-not-reduced, which gives it as x + p.' ],
    [ 'cose-ed25519',         'An Ed25519 COSE_Key identified by its thumbprint.' ],
    [ 'cose-p256',            'A P-256 COSE_Key of both coordinates.' ],
    [ 'cose-mldsa65',         'An ML-DSA-65 COSE_Key of the key type AKP.' ],
    [ 'cose-more-parameters', 'A P-256 COSE_Key naming a kid, its algorithm and its operations: its thumbprint is the one of its required parameters alone (RFC 9679).' ],
    [ 'chain-valid',          'An Ed25519 key with its certificate and the root issuing it.', CHAINED ],
    [ 'chain-issuer-case',    'A certificate naming its issuer in other letters, upper and lower, and with a space more: the same name by the comparison of RFC 5280 7.1.', CHAINED ],
    [ 'chain-issuer-no-usage', 'A root without keyUsage: what it does not restrict is allowed.', CHAINED ],
    [ 'leaf-no-basic',        'A meter certificate without basicConstraints: no CA.', CHAINED ],
    [ 'leaf-no-usage',        'A meter certificate without keyUsage.', CHAINED ],
    [ 'ca-path-length-2-31-1', 'A root of pathLenConstraint 2,147,483,647, the largest one.', CHAINED ],
    [ 'leaf-ends-now',        'A meter certificate valid until the very second it is evaluated at.', CHAINED ],
    [ 'leaf-begins-now',      'A meter certificate valid from the very second it is evaluated at.', CHAINED ],
    [ 'cose-chain-valid',     'A COSE_Key with a certificate of the SubjectPublicKeyInfo of the same key.', CHAINED ],
];

/** The keys refused, by the key each is held beside: [ name, description, reason, or the one of each implementation, { deviates } ] */
const REFUSED = {
    ed25519: [
        [ 'base64-empty',          'A key of an empty text.', NO_BASE64 ],
        [ 'base64-blank',          'A key of one space.', NO_BASE64 ],
        [ 'base64-pad-bits',       'A key whose last Base64 letter has a bit beyond its last byte: another text of the same bytes.', NO_BASE64 ],
        [ 'base64-unpadded',       'A key in Base64 without its padding.', NO_BASE64 ],
        [ 'base64-line-break',     'A key in Base64 with a line break.', NO_BASE64 ],
        [ 'base64-url',            'A key in the alphabet of base64url.', NO_BASE64 ],
        [ 'der-empty-sequence',    'A key of an empty SEQUENCE.', 'Bad sequence size: 0' ],
        [ 'der-integer',           'A key of an INTEGER.', 'illegal object in GetInstance' ],
        [ 'der-truncated',         'A SubjectPublicKeyInfo without its last byte.', 'object truncated by 1' ],
        [ 'der-trailing',          'A SubjectPublicKeyInfo and one byte after it, both identified.', 'extra data found after object' ],
        [ 'der-long-length',       'A SubjectPublicKeyInfo of BER, its length in two bytes where one is enough.', NO_DER ],
        [ 'der-pad-bits',          'A SubjectPublicKeyInfo whose BIT STRING has one unused bit.', 'A measurement SubjectPublicKeyInfo bit string must have zero unused pad bits!' ],
        [ 'der-three-elements',    'A SubjectPublicKeyInfo of a third element after its key.', 'Bad sequence size: 3' ],
        [ 'der-octet-string',      'A SubjectPublicKeyInfo giving its key as an OCTET STRING.', 'illegal object in GetInstance' ],
        [ 'der-three-parameters',  'A SubjectPublicKeyInfo of an AlgorithmIdentifier of three elements.', 'Bad sequence size: 3' ],
        [ 'ed25519-null',          'An Ed25519 SubjectPublicKeyInfo of NULL parameters, which it must omit.', 'An EdDSA SubjectPublicKeyInfo must omit algorithm parameters [RFC 8410]!' ],
        [ 'ed25519-31-bytes',      'An Ed25519 key of 31 bytes.', NO_ED25519 ],
        [ 'ed25519-neutral',       'The neutral element of Ed25519, a point of order 1: any signature could be made for it.', NO_ED25519 ],
        [ 'ed25519-order-2',       'The point of order 2 of Ed25519.', NO_ED25519 ],
        [ 'ed25519-order-4',       'A point of order 4 of Ed25519.', NO_ED25519 ],
        [ 'ed25519-order-8',       'A point of order 8 of Ed25519.', NO_ED25519 ],
        [ 'ed25519-y-not-reduced', 'An Ed25519 key whose y is p + 3, not reduced: another text of the point of y = 3.', NO_ED25519 ],
        [ 'ed25519-off-curve',     'An Ed25519 key of y = 2, which no point has.', NO_ED25519 ],
        [ 'x25519',                'An X25519 SubjectPublicKeyInfo, a key that signs nothing.', "Unsupported measurement public key algorithm '1.3.101.110'!" ],
        [ 'id-uppercase',          'The key of meterKey-ed25519 identified by the same SHA-256 in upper case.', OTHER_ID ],
        [ 'id-thumbprint',         'The key of meterKey-ed25519, a SubjectPublicKeyInfo, identified by its COSE thumbprint.', OTHER_ID ],
    ],
    p256: [
        [ 'ec-no-curve',           'An EC SubjectPublicKeyInfo without a curve.', NO_CURVE ],
        [ 'ec-null-curve',         'An EC SubjectPublicKeyInfo of NULL parameters.', NO_CURVE ],
        [ 'ec-explicit-curve',     'An EC SubjectPublicKeyInfo giving a SEQUENCE of parameters instead of the name of a curve.', [ "Unsupported EC measurement curve '", 'Explicit EC curve parameters are not supported for measurement keys' ] ],
        [ 'ec-brainpoolP224r1',    'A key of brainpoolP224r1, no curve of the specification.', "Unsupported EC measurement curve '1.3.36.3.3.2.8.1.1.5'!" ],
        [ 'ec-sm2',                'A key of the curve of SM2, no curve of the specification.', "Unsupported EC measurement curve '1.2.156.10197.1.301'!" ],
        [ 'ec-off-curve',          'A P-256 key whose y differs in one bit: no point of the curve.', NO_POINT ],
        [ 'ec-hybrid',             'A P-256 key in the hybrid form (0x06 or 0x07).', NO_POINT ],
        [ 'ec-infinity',           'The point at infinity of P-256.', NO_POINT ],
        [ 'ec-short',              'An uncompressed P-256 point without its last byte.', NO_POINT ],
        [ 'ec-empty',              'An EC SubjectPublicKeyInfo of an empty BIT STRING.', NO_POINT ],
        [ 'ec-compressed-off-curve', 'A compressed P-256 point of an x no point has.', NO_POINT ],
        [ 'ec-x-not-reduced',      'The point of meterKey-ec-x-reduced given with x + p.', NO_POINT, { control: 'ec-x-reduced' } ],
    ],
    ed448: [
        [ 'ed448-56-bytes',        'An Ed448 key of 56 bytes.', NO_ED448 ],
        [ 'ed448-last-byte',       'An Ed448 key whose last byte holds more than the sign of x.', NO_ED448 ],
    ],
    mldsa65: [
        [ 'mldsa65-null',          'An ML-DSA-65 SubjectPublicKeyInfo of NULL parameters, which it must omit.', 'An ML-DSA SubjectPublicKeyInfo must omit algorithm parameters [RFC 9881]!' ],
        [ 'mldsa65-short',         'An ML-DSA-65 key of 1951 bytes.', 'Invalid ML-DSA-65 measurement public key length (1951 != 1952)!' ],
    ],
    'cose-ed25519': [
        [ 'cose-array',            'A COSE_Key of a CBOR array.', `${COSE_INVALID}A COSE key must be a CBOR map, but was a CBOR ` ],
        [ 'cose-label-twice',      'A COSE_Key naming its curve twice.', [ `${COSE_INVALID}Duplicate CBOR map key -1!`, `${COSE_INVALID}A map contains the same key twice.` ] ],
        [ 'cose-no-key-type',      'A COSE_Key without a key type.', `${COSE_INVALID}A COSE key must have a key type!` ],
        [ 'cose-text-key-type',    'A COSE_Key naming its key type as a text.', `${COSE_INVALID}The key type of a COSE key must be an integer!` ],
        [ 'cose-rsa',              'An RSA COSE_Key.', "Unsupported COSE measurement key type '" ],
        [ 'cose-symmetric',        'A symmetric COSE_Key: its key is a secret.', PRIVATE ],
        [ 'cose-key-type-99',      'A COSE_Key of a key type nobody registered.', "Unsupported COSE measurement key type '99'!" ],
        [ 'cose-okp-private',      'An Ed25519 COSE_Key with a private part.', PRIVATE ],
        [ 'cose-okp-y',            'An Ed25519 COSE_Key with a y.', NO_OKP ],
        [ 'cose-okp-no-x',         'An Ed25519 COSE_Key without its key.', NO_OKP ],
        [ 'cose-okp-no-curve',     'An OKP COSE_Key without a curve.', NO_OKP ],
        [ 'cose-okp-x25519',       'An X25519 COSE_Key, a key that signs nothing.', 'Only Ed25519 and Ed448 OKP COSE measurement keys are supported!' ],
        [ 'cose-okp-31-bytes',     'An Ed25519 COSE_Key of 31 bytes.', 'Invalid Ed25519 COSE public key length!' ],
        [ 'cose-okp-neutral',      'The neutral element of Ed25519 as a COSE_Key.', 'The measurement key is not a valid Ed25519 public key!' ],
        [ 'cose-unordered',        'An Ed25519 COSE_Key whose labels are not in their deterministic order, identified by its thumbprint.', NO_THUMBPRINT ],
        [ 'cose-long-integer',     'An Ed25519 COSE_Key whose key type takes two bytes where one is enough, identified by its thumbprint.', NO_THUMBPRINT ],
        [ 'cose-indefinite',       'An Ed25519 COSE_Key of indefinite length.', NO_THUMBPRINT ],
    ],
    'cose-p256': [
        [ 'cose-ec2-private',      'A P-256 COSE_Key with a private part.', PRIVATE ],
        [ 'cose-ec2-no-curve',     'An EC2 COSE_Key without a curve.', NO_EC2 ],
        [ 'cose-ec2-ed25519',      'An EC2 COSE_Key naming the curve of Ed25519.', NO_EC2 ],
        [ 'cose-ec2-no-y',         'A P-256 COSE_Key without a y.', NO_EC2 ],
        [ 'cose-ec2-sign-bit',     'A P-256 COSE_Key giving the sign of its y alone, which RFC 9053 allows, identified by the SHA-256 of its bytes.', NO_THUMBPRINT ],
        [ 'cose-ec2-sign-bit-thumbprint', 'A P-256 COSE_Key giving the sign of its y alone, identified by the thumbprint of both coordinates: x and y must be given.', NO_THUMBPRINT ],
        [ 'cose-ec2-short-x',      'A P-256 COSE_Key of an x of 31 bytes.', NO_EC2 ],
        [ 'cose-ec2-off-curve',    'A P-256 COSE_Key whose y differs in one bit: no point of the curve.', 'The measurement point is not on secp256r1!' ],
        [ 'cose-id-of-its-bytes',  'A P-256 COSE_Key naming its algorithm, identified by the SHA-256 of its bytes, not by its thumbprint.', NO_THUMBPRINT ],
    ],
    'cose-mldsa65': [
        [ 'cose-akp-private',      'An ML-DSA-65 COSE_Key with a private part.', PRIVATE ],
        [ 'cose-akp-no-algorithm', 'An AKP COSE_Key without an algorithm.', NO_AKP ],
        [ 'cose-akp-es256',        'An AKP COSE_Key of the algorithm ES256.', NO_AKP ],
        [ 'cose-akp-no-pub',       'An ML-DSA-65 COSE_Key without its key.', NO_AKP ],
        [ 'cose-akp-short',        'An ML-DSA-65 COSE_Key of 1951 bytes.', NO_AKP ],
    ],
    'chain-valid': [
        [ 'chain-empty',           'A certificateChain of no certificates.', NO_CHAIN ],
        [ 'chain-null',            'A certificateChain of null.', NO_CHAIN ],
        [ 'chain-text',            'A certificateChain of one certificate, not of an array.', NO_CHAIN ],
        [ 'chain-number',          'A certificateChain whose second entry is a number.', 'The certificate 2 of the measurement public key must be canonical Base64!' ],
        [ 'chain-unpadded',        'A meter certificate in Base64 without its padding.', `${CERTIFICATE} must be canonical Base64!` ],
        [ 'chain-empty-text',      'A meter certificate of an empty text.', `${CERTIFICATE} must be canonical Base64!` ],
        [ 'chain-other-key',       'The certificate of another key.', OTHER_KEY ],
        [ 'chain-no-certificate',  'A SEQUENCE of one INTEGER instead of a meter certificate.', `${CERTIFICATE} is invalid: ` ],
        [ 'chain-trailing',        'A meter certificate and one byte after it.', `${CERTIFICATE} must be DER encoded!` ],
        [ 'chain-truncated',       'A meter certificate without its last byte.', `${CERTIFICATE} is invalid: ` ],
        [ 'chain-unordered',       'A certificateChain beginning with its root.', OTHER_KEY ],
        [ 'chain-signature',       'A meter certificate whose signature differs in one bit.', NOT_ISSUED ],
        [ 'chain-other-issuer',    'A meter certificate signed by the root, naming another CA as its issuer.', NOT_ISSUED ],
        [ 'chain-issuer-no-basic', 'A root without basicConstraints: no CA.', NOT_ISSUED ],
        [ 'chain-issuer-crl-only', 'A root whose keyUsage allows cRLSign, not keyCertSign.', NOT_ISSUED ],
        [ 'leaf-usage-none',       'A meter certificate whose keyUsage allows nothing.', NO_SIGNATURES ],
        [ 'leaf-usage-octets',     'A meter certificate whose keyUsage is an OCTET STRING.', `${CERTIFICATE} is invalid: ` ],
        [ 'leaf-usage-not-der',    'A meter certificate whose keyUsage has one byte after its BIT STRING.', `${CERTIFICATE} is invalid: ` ],
        [ 'leaf-usage-empty',      'A meter certificate whose keyUsage is empty.', `${CERTIFICATE} is invalid: ` ],
        [ 'leaf-basic-false',      'A meter certificate whose basicConstraints writes cA as FALSE, its default, which DER omits.', `${CERTIFICATE} ${NO_BASIC}`, { deviates: 'basic-constraints-writing-false' } ],
        [ 'leaf-basic-true-1',     'A meter certificate whose basicConstraints writes a BOOLEAN of 01, TRUE in BER, not in DER.', `${CERTIFICATE} ${NO_BASIC}` ],
        [ 'leaf-basic-null',       'A meter certificate whose basicConstraints is NULL.', `${CERTIFICATE} is invalid: ` ],
        [ 'leaf-basic-empty',      'A meter certificate whose basicConstraints is empty.', `${CERTIFICATE} is invalid: ` ],
        [ 'ca-path-length-2-31',   'A root of pathLenConstraint 2,147,483,648, one more than the largest.', `The certificate 2 of the measurement public key ${NO_BASIC}`, { control: 'ca-path-length-2-31-1' } ],
        [ 'ca-basic-three',        'A root whose basicConstraints has a third element.', 'The certificate 2 of the measurement public key is invalid: ' ],
        [ 'leaf-utc-without-seconds', 'A meter certificate whose times leave out their seconds, which RFC 5280 4.1.2.5.1 asks for.', [ `${CERTIFICATE} must be DER encoded!`, `${CERTIFICATE} has invalid X.509 name or time fields: ` ] ],
        [ 'leaf-utc-offset',       'A meter certificate whose times name an offset instead of Z.', [ `${CERTIFICATE} must be DER encoded!`, `${CERTIFICATE} has invalid X.509 name or time fields: ` ] ],
        [ 'leaf-month-13',         'A meter certificate valid from a 13th month.', [ `${CERTIFICATE} is invalid: `, `${CERTIFICATE} has invalid X.509 name or time fields: ` ] ],
        [ 'leaf-time-integer',     'A meter certificate valid from an INTEGER.', `${CERTIFICATE} is invalid: ` ],
        [ 'leaf-one-time',         'A meter certificate of one time alone.', `${CERTIFICATE} is invalid: ` ],
        [ 'leaf-times-swapped',    'A meter certificate valid until before it begins.', NOT_VALID ],
        [ 'leaf-ended',            'A meter certificate that ended one second before it is evaluated.', NOT_VALID, { control: 'leaf-ends-now' } ],
        [ 'leaf-begins-later',     'A meter certificate that begins one second after it is evaluated.', NOT_VALID, { control: 'leaf-begins-now' } ],
    ],
    'cose-chain-valid': [
        [ 'cose-chain-other-key',  'A COSE_Key with the certificate of another key.', OTHER_KEY ],
    ],
};

export { FILE as REFUSED_METER_KEYS_FILE, refusedMeterKeyDocument, refusedMeterKeyVectors };
