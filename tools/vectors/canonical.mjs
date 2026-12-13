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

import { CSHARP, SPEC, STYX_README, STYX_TESTS, TYPESCRIPT, anchor, fail } from '../lib/config.mjs';
import { cborOf, parseRaw } from '../lib/encoding.mjs';
import { ids, quoted, source, vectorFile } from '../lib/io.mjs';


// =====================================================================================================================
//  1. Canonical JSON and deterministic CBOR (Styx), and what POI refuses to read (section 1)
// =====================================================================================================================

function canonicalVectors() {

    // Styx/Illias/JSON/README.md, section 4: JSON input, canonical JSON, deterministic CBOR as written there.
    const table = [
        [ '{ "b" : 1, "a" : [ 1.0, 1, 1.50, 100, -2, 0.10 ], "aa" : "x", "c" : null, "d" : true }', '{"a":[1.0,1,1.50,100,-2,0.10],"aa":"x","b":1,"c":null,"d":true}', 'a5 6161 86 c482200a 01 c482211896 1864 21 c482210a 6162 01 6163 f6 6164 f5 626161 6178', 'Properties sorted, whitespace removed, decimals keep their scale; in CBOR, keys sorted by their encodings and decimals as decimal fractions.' ],
        [ '{"aa":1,"b":2,"a":3,"é":4}',                                                             '{"a":3,"aa":1,"b":2,"é":4}',                                       'a4 6161 03 6162 02 626161 01 62c3a9 04',                                                        'Ordinal order of the names in JSON, bytewise order of their encodings in CBOR.' ],
        [ '{"o":{},"a":[],"s":""}',                                                                 '{"a":[],"o":{},"s":""}',                                           'a3 6161 80 616f a0 6173 60',                                                                   'Empty containers and strings.' ],
        [ '[22000.0, -1.5, 0.000, 79228162514264337593543950335]',                                  '[22000.0,-1.5,0.000,79228162514264337593543950335]',               '84 c482201a00035b60 c482202e c4822200 c24cffffffffffffffffffffffff',                           'Decimal fractions, and the largest mantissa of a decimal as a bignum.' ],
        [ '[18446744073709551615, -9223372036854775809]',                                           '[18446744073709551615,-9223372036854775809]',                      '82 1bffffffffffffffff 3b8000000000000000',                                                     'Integers beyond 64 bit signed, as major types 0 and 1.' ],
        [ '[1.0, 1, 1.50, 0.000, -0.0, 100, 1e-7, 1.5e2, 1E-2]',                                    '[1.0,1,1.50,0.000,0.0,100,0.0000001,150,0.01]',                    undefined,                                                                                      'Exponents written out, a negative zero loses its sign.' ],
        [ '["1.10 kWh", "2026-10-12T12:00:00Z"]',                                                   '["1.10 kWh","2026-10-12T12:00:00Z"]',                              '82 68312e3130206b5768 74323032362d31302d31325431323a30303a30305a',                            'Strings stay strings: no reading, no point in time.' ],
        [ '{"b":1,"a":2,"B":3,"é":4,"aa":5,"😀":6,"｡":7}',                                          '{"B":3,"a":2,"aa":5,"b":1,"é":4,"\\uD83D\\uDE00":6,"｡":7}',         undefined,                                                                                      'UTF-16 code unit order: U+1F600 (D83D DE00) before U+FF61, and written as its escaped surrogate pair.' ],
    ];

    const vectors = table.map(([ input, canonicalJSON, cbor, description ], index) => ({
        id:           `styx-4-${String(index + 1).padStart(2, '0')}`,
        description,
        source:       `${STYX_README}, section 4`,
        input:        quoted(STYX_README, input, 'the JSON input of a vector'),
        expected:     {
            canonical:  quoted(STYX_README, canonicalJSON, 'the canonical JSON of a vector'),
            ...(cbor === undefined ? {} : { cborHex: quoted(STYX_README, cbor, 'the CBOR of a vector').replaceAll(' ', '') }),
        },
    }));

    // The deterministic CBOR this script writes for the cbor ETags of section 7, against the vectors of Styx giving it.
    for (const [ input, , cbor ] of table.filter(([ , , cbor ]) => cbor !== undefined))
        anchor(`the deterministic CBOR of ${input}`, cborOf(parseRaw(input)).toString('hex'), cbor.replaceAll(' ', ''));

    // The escaping table of Styx (section 2.3), one code point per vector, given in the input as a JSON escape so that
    // this file stays readable; the expected canonical JSON is the string as Styx writes it.
    const escaped  = [ [ 0x22, '\\"' ], [ 0x5C, '\\\\' ], [ 0x08, '\\b' ], [ 0x0C, '\\f' ], [ 0x0A, '\\n' ], [ 0x0D, '\\r' ], [ 0x09, '\\t' ],
                       ...[ 0x01, 0x1F, 0x7F, 0x85, 0xA0, 0x378, 0x2028, 0x2029, 0x1680, 0x2000, 0x200A, 0x202F, 0x205F, 0x3000, 0xE000, 0xFDD0, 0xFEFF, 0xFFFE ].map(code => [ code, undefined ]),
                       [ 0x10000, '\\uD800\\uDC00' ], [ 0x1F600, '\\uD83D\\uDE00' ], [ 0x10FFFF, '\\uDBFF\\uDFFF' ] ];
    const verbatim = [ 0x20, 0x27, 0x2B, 0x2F, 0x3C, 0x3E, 0x26, 0x60, 0x7E, 0xAD, 0xE9, 0x300, 0x600, 0x200B, 0x200D, 0x2066, 0x20AC, 0xFFF9, 0xFF61, 0xFFFD ];

    const hex4     = (code) => code.toString(16).toUpperCase().padStart(4, '0');
    const asInput  = (code) => code > 0xFFFF
                                   ? '"' + [ ...String.fromCodePoint(code) ].flatMap(c => [ c.charCodeAt(0), c.charCodeAt(1) ]).map(unit => '\\u' + hex4(unit)).join('') + '"'
                                   : `"\\u${hex4(code)}"`;

    for (const [ code, expected ] of escaped) {
        const written = expected ?? `\\u${hex4(code)}`;
        if (expected === undefined)
            quoted(STYX_TESTS, `Esc("${hex4(code)}")`, `that U+${hex4(code)} is escaped`);
        vectors.push({
            id:           `styx-escape-${hex4(code)}`,
            description:  `U+${hex4(code)} is escaped${code === 0x378 ? ' (unassigned in the Unicode version of the runtime: see section 5 of the Styx README)' : ''}.`,
            source:       `${STYX_README}, section 2.3; ${STYX_TESTS}`,
            input:        asInput(code),
            expected:     { canonical: `"${written}"` },
        });
    }

    for (const code of verbatim) {
        quoted(STYX_TESTS, `0x${code.toString(16).toUpperCase()}`, `that U+${hex4(code)} is written as it is`);
        vectors.push({
            id:           `styx-verbatim-${hex4(code)}`,
            description:  `U+${hex4(code)} is written as it is, in UTF-8.`,
            source:       `${STYX_README}, section 2.3; ${STYX_TESTS}`,
            input:        asInput(code),
            expected:     { canonical: `"${String.fromCodePoint(code)}"` },
        });
    }

    vectors.push({
        id:           'styx-lone-surrogate',
        description:  'An unpaired surrogate is written as U+FFFD.',
        source:       `${STYX_README}, section 2.3`,
        input:        '"\\uD800x"',
        expected:     { canonical: '"�x"' },
    });
    quoted(STYX_README, 'A string MUST NOT contain an unpaired surrogate; Styx writes U+FFFD instead', 'what it writes for an unpaired surrogate');

    // An unpaired surrogate is read as U+FFFD, the string Styx writes: the names of an object are ordered as that string,
    // and deterministic CBOR holds it as canonical JSON does (D26 to D28, where WWCP_POI.TS kept the surrogate it read).
    const asRead = (text) => text.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
    if (asRead('\uD800x\uDC00\uD83D\uDE00') !== '\uFFFDx\uFFFD\uD83D\uDE00')
        fail('canonical: an unpaired surrogate is not read as U+FFFD');
    vectors.push({
        id:           'styx-lone-surrogate-key-order',
        description:  'A name that is an unpaired surrogate is ordered as U+FFFD, the name written: after U+E000, not before it.',
        source:       `${STYX_README}, sections 2.3 and 4`,
        input:        '{"\\uE000":1,"\\uD800":2}',
        expected:     { canonical: `{"\\uE000":1,"${asRead('\uD800')}":2}` },
    });
    vectors.push({
        id:           'styx-lone-surrogate-cbor',
        description:  'An unpaired surrogate is U+FFFD in deterministic CBOR as in canonical JSON: the text string EF BF BD 78.',
        source:       `${STYX_README}, section 2.3`,
        input:        '"\\uD800x"',
        expected:     { canonical: `"${asRead('\uD800')}x"`, cborHex: cborOf(parseRaw(`"${asRead('\uD800')}x"`)).toString('hex') },
    });

    // A number a decimal holds, though written with an exponent beyond what it holds as written (D25): its value is a
    // whole number of at most 96 bits, written out. Calculated with integers, its CBOR as the generator writes the number.
    for (const [ id, input, description ] of [
             [ 'decimal-zero-exponent',          '0e30',                                'Zero with an exponent of 30: zero.' ],
             [ 'decimal-zero-fraction-exponent', '0.0e+31',                             'Zero of one decimal place with an exponent of 31: zero, its scale -30 written out.' ],
             [ 'decimal-negative-zero-exponent', '-0E+40',                              'A negative zero with an exponent of 40: zero, without its sign.' ],
             [ 'decimal-exponent-whole',         '0.007304095356640839556702203836e31', 'A fraction of 30 decimal places with an exponent of 31: a whole number of 29 digits, below 2^96.' ] ]) {
        const match    = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?[eE]([+-]?[0-9]+)$/.exec(input) ?? fail(`canonical: '${input}' is no number with an exponent`);
        const scale    = BigInt((match[3] ?? '').length) - BigInt(match[4]);
        const mantissa = BigInt(match[2] + (match[3] ?? ''));
        if (scale > 0n || mantissa * 10n ** -scale > 2n ** 96n - 1n)
            fail(`canonical: '${input}' is no whole number a decimal holds`);
        const value    = mantissa * 10n ** -scale;
        const written  = `${match[1] === '-' && value !== 0n ? '-' : ''}${value}`;
        vectors.push({
            id,
            description,
            source:       `${SPEC}, section 1; ${STYX_README}, section 4`,
            input,
            expected:     { canonical: written, cborHex: cborOf(parseRaw(written)).toString('hex') },
        });
    }

    // What a reader MUST refuse (SPECIFICATION.md section 1, Styx section 1), and what RFC 8259 does not call JSON at all.
    const refuse = [
        [ 'decimal-scale',         '1e-30',                                   'decimalOutOfRange', 'More than 28 decimal places: a decimal can not hold it as written.' ],
        [ 'decimal-scale-2',       '1.0000000000000000000000000000000001',    'decimalOutOfRange', 'More than 28 decimal places.' ],
        [ 'decimal-mantissa',      '7922816251426433759354395033.6',          'decimalOutOfRange', 'A mantissa above 96 bits.' ],
        [ 'decimal-mantissa-exponent', '1e30',                                'decimalOutOfRange', 'A mantissa above 96 bits, written with an exponent: 10^30.' ],
        [ 'decimal-exponent',      '1e1001',                                  'decimalOutOfRange', 'An exponent no decimal holds at all: its scale beyond 1000 (1e1000 would be a mantissa above 96 bits).' ],
        [ 'decimal-exponent-huge', '1e-99999999999999999999',                 'decimalOutOfRange', 'An exponent beyond what a number of 64 bits holds, to be refused without calculating its power.' ],
        [ 'duplicate-property',    '{"a":1,"a":2}',                           'duplicateProperty', 'An object names a property twice.' ],
        [ 'duplicate-nested',      '{"x":{"b":true,"b":true}}',               'duplicateProperty', 'A nested object names a property twice, the same value both times.' ],
        [ 'trailing-comma-array',  '[1,]',                                    'syntax',            'RFC 8259: no trailing comma in an array.',
          "Invalid JSON at position 3: unexpected ']'!" ],
        [ 'trailing-comma-object', '{"a":1,}',                                'syntax',            'RFC 8259: no trailing comma in an object.',
          "Invalid JSON at position 7: expected a property name!" ],
        [ 'comment',               '{"a":1/* a comment */}',                  'syntax',            'RFC 8259: JSON has no comments.',
          "Invalid JSON at position 6: expected ',' or '}'!" ],
        [ 'single-quotes',         "{'a':1}",                                 'syntax',            'RFC 8259: strings are written in double quotes.',
          "Invalid JSON at position 1: expected a property name!" ],
        [ 'unquoted-name',         '{a:1}',                                   'syntax',            'RFC 8259: names are strings.',
          "Invalid JSON at position 1: expected a property name!" ],
        [ 'nan',                   '[NaN]',                                   'syntax',            'RFC 8259: NaN is no number.',
          "Invalid JSON at position 1: unexpected 'N'!" ],
        [ 'infinity',              '[Infinity]',                              'syntax',            'RFC 8259: Infinity is no number.',
          "Invalid JSON at position 1: unexpected 'I'!" ],
        [ 'leading-zero',          '[01]',                                    'syntax',            'RFC 8259: no leading zeros.',
          "Invalid JSON at position 2: expected ',' or ']'!" ],
        [ 'leading-plus',          '[+1]',                                    'syntax',            'RFC 8259: no leading plus.',
          "Invalid JSON at position 1: unexpected '+'!" ],
        [ 'bare-fraction',         '[.5]',                                    'syntax',            'RFC 8259: a fraction needs an integer part.',
          "Invalid JSON at position 1: unexpected '.'!" ],
        [ 'trailing-dot',          '[1.]',                                    'syntax',            'RFC 8259: a fraction needs digits.',
          "Invalid JSON at position 2: expected ',' or ']'!" ],
        [ 'hex-number',            '[0x10]',                                  'syntax',            'RFC 8259: no hexadecimal numbers.',
          "Invalid JSON at position 2: expected ',' or ']'!" ],
        [ 'invalid-escape',        '["\\x41"]',                               'syntax',            'RFC 8259: \\x is no escape.',
          "Invalid JSON at position 3: an invalid escape!" ],
        [ 'raw-control-character', '["a\tb"]',                                'syntax',            'RFC 8259: a control character in a string must be escaped.',
          "Invalid JSON at position 3: a control character within a string!" ],
        [ 'second-value',          '{"a":1} {"b":2}',                         'syntax',            'Two JSON texts are not one: what follows the first value must not be dropped silently.',
          "Invalid JSON at position 8: more than one JSON value!" ],
        [ 'unclosed',              '{"a":[1,2}',                              'syntax',            'Not closed.',
          "Invalid JSON at position 9: expected ',' or ']'!" ],
        [ 'empty',                 '',                                        'syntax',            'No JSON text at all.',
          "Invalid JSON at position 0: unexpected end!" ],
    ];

    quoted(SPEC, 'MUST be refused, not rounded; so MUST an object that names a property twice.', 'that decimals and duplicates are refused');
    quoted(SPEC, 'without quotes, `01` and `0x10`, a raw control character in a string, and a second value after the first.', 'that what RFC 8259 does not call JSON is refused');

    // Why a decimal does not hold a number, which property an object names twice, and where a text stops being JSON, both
    // implementations word alike (Decimal.parse and the reader of WWCP_POI.TS, POIJSON of WWCP_POI3 since 07691c7,
    // ef64372 and 731f02d): the reason of such a refusal - of a decimal and a duplicate calculated, of what RFC 8259 does
    // not call JSON as the vector gives it, the position where the reader of WWCP_POI.TS stops.
    const reasonOf = (expectedError, input, syntaxReason) => {
        if (expectedError === 'syntax')
            return syntaxReason ?? fail(`'${input}': a refusal of what RFC 8259 does not call JSON without its reason`);
        if (expectedError === 'duplicateProperty')
            return duplicateReasonOf(input);
        if (expectedError !== 'decimalOutOfRange')
            return undefined;
        const match = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(input) ?? fail(`'${input}' is no JSON number`);
        const exponent = BigInt(match[4] ?? '0');
        const scale    = BigInt((match[3] ?? '').length) - exponent;
        const mantissa = BigInt((match[2] + (match[3] ?? '')).replace(/^0+(?=.)/, ''));
        if (scale > 2n ** 53n - 1n || -scale > 2n ** 53n - 1n || -scale > 1000n)
            return `The number '${input}' can not be held as a decimal!`;
        if (scale > 28n)
            return `The number '${input}' has more than 28 decimal places, which a decimal can not hold!`;
        if ((scale < 0n ? mantissa * 10n ** -scale : mantissa) > 2n ** 96n - 1n)
            return `The mantissa of the number '${input}' is above 96 bits, which a decimal can not hold!`;
        fail(`'${input}' is a number a decimal holds`);
    };

    // A property named twice: the position is the UTF-16 index right after the closing quote of the name read the second
    // time, as WWCP_POI.TS's parser counts it. A reader of what these vectors write - objects, arrays, strings without
    // an escape, numbers, true, false, null - and of nothing else.
    function duplicateReasonOf(input) {
        let at = 0;
        const space  = () => { while (at < input.length && ' \t\n\r'.includes(input[at])) at++; };
        const expect = c  => { if (input[at] !== c) fail(`'${input}': '${c}' expected at ${at}`); at++; };
        const string = () => {
            expect('"');
            const end = input.indexOf('"', at);
            if (end < 0 || input.slice(at, end).includes('\\'))
                fail(`'${input}': a string this reader does not read at ${at}`);
            const text = input.slice(at, end);
            at = end + 1;
            return text;
        };
        const value = () => {
            space();
            if (input[at] === '{') {
                at++;
                const names = new Set();
                space();
                if (input[at] === '}') { at++; return null; }
                for (;;) {
                    space();
                    const name = string();
                    if (names.has(name))
                        return `Invalid JSON at position ${at}: the property '${name}' is named twice!`;
                    names.add(name);
                    space(); expect(':');
                    const found = value();
                    if (found !== null) return found;
                    space();
                    if (input[at] === ',') { at++; continue; }
                    expect('}');
                    return null;
                }
            }
            if (input[at] === '[') {
                at++;
                space();
                if (input[at] === ']') { at++; return null; }
                for (;;) {
                    const found = value();
                    if (found !== null) return found;
                    space();
                    if (input[at] === ',') { at++; continue; }
                    expect(']');
                    return null;
                }
            }
            if (input[at] === '"') { string(); return null; }
            const literal = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(input.slice(at))
                         ?? fail(`'${input}': no value at ${at}`);
            at += literal[0].length;
            return null;
        };
        return value() ?? fail(`'${input}' names no property twice`);
    }

    const invalidInputs = refuse.map(([ id, input, expectedError, description, syntaxReason ]) => {
        const reason = reasonOf(expectedError, input, syntaxReason);
        return {
            id:            `refuse-${id}`,
            description,
            source:        expectedError === 'syntax' ? 'RFC 8259; ' + `${STYX_README}, section 1` : `${SPEC}, section 1; ${STYX_README}, section 1`,
            input,
            expectedError,
            ...(reason === undefined ? {} : { reason }),
        };
    });

    // Two names an object holds as one, read as U+FFFD (D27): canonical JSON would name it twice. Both refuse them in the
    // same words since WWCP_POI 88cc78a and WWCP_POI.TS 9373312, the position after the name read the second time.
    for (const [ id, input, description ] of [
             [ 'duplicate-lone-surrogate',  '{"\\uD800":1,"\\uFFFD":2}', 'An unpaired surrogate and U+FFFD as names: both U+FFFD as read, so one property named twice.' ],
             [ 'duplicate-lone-surrogates', '{"\\uD800":1,"\\uDC00":2}', 'Two unpaired surrogates as names, a high and a low one apart: both U+FFFD as read.' ] ])
        invalidInputs.push({
            id:             `refuse-${id}`,
            description,
            source:         `${SPEC}, section 1; ${STYX_README}, sections 1 and 2.3`,
            input,
            expectedError:  'duplicateProperty',
            reason:         `Invalid JSON at position 20: the property '${asRead('\uD800')}' is named twice!`,
        });

    // Bytes that are no UTF-8 (P17, RFC 8259 section 8.1): refused as they are read, before any JSON is read of them, by
    // the readers of bytes of both, POIJSON.Read(Stream) and parseJSONBytes. Each is confirmed by a strict decoder first.
    const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    const invalidUTF8Inputs = [];
    for (const [ id, hex, description ] of [
             [ 'lone-continuation',  '5b2280225d',       'A continuation byte 0x80 in a string, with no byte before it to continue.' ],
             [ 'overlong',           '5b22c080225d',     'U+0000 written in two bytes, C0 80: an overlong form.' ],
             [ 'overlong-3',         '5b22e08080225d',   'U+0000 written in three bytes, E0 80 80: an overlong form.' ],
             [ 'surrogate',          '5b22eda080225d',   'The surrogate U+D800 written in UTF-8, ED A0 80: UTF-8 carries no surrogates.' ],
             [ 'truncated',          '5b22e282225d',     'The first two of the three bytes of U+20AC in a string, E2 82, then its closing quote.' ],
             [ 'beyond-f4',          '5b22f5808080225d', 'A lead byte F5, of no code point UTF-8 writes.' ],
             [ 'above-10ffff',       '5b22f4908080225d', 'F4 90 80 80, a code point above U+10FFFF.' ],
             [ 'in-name',            '7b2280223a317d',   'A continuation byte 0x80 as the name of a property.' ],
             [ 'truncated-at-end',   '5b2261225de282',   'A JSON text followed by the first two bytes of U+20AC, E2 82, at its very end.' ] ]) {
        let refused = false;
        try { strict.decode(Buffer.from(hex, 'hex')); } catch { refused = true; }
        if (!refused)
            fail(`canonical (invalid UTF-8) ${id}: ${hex} is UTF-8`);
        invalidUTF8Inputs.push({
            id:             `refuse-utf8-${id}`,
            description,
            source:         `RFC 8259, section 8.1; ${SPEC}, section 1`,
            inputHex:       hex,
            expectedError:  'utf8',
            reasons:        { [CSHARP]: 'The encoded data was not valid for encoding utf-8', [TYPESCRIPT]: 'Invalid UTF-8 in JSON document' },
        });
    }
    if (strict.decode(Buffer.from('efbbbf7b7d', 'hex')) !== '\uFEFF{}')
        fail('canonical (invalid UTF-8): a byte order mark is not read as U+FEFF');
    invalidUTF8Inputs.push({
        id:             'refuse-utf8-byte-order-mark',
        description:    'A JSON text after a byte order mark, EF BB BF: valid UTF-8, read as U+FEFF, which no JSON text begins with.',
        source:         `RFC 8259, sections 2 and 8.1; ${SPEC}, section 1`,
        inputHex:       'efbbbf7b7d',
        expectedError:  'syntax',
        reason:         "Invalid JSON at position 0: unexpected '\uFEFF'!",
    });

    return vectorFile(
        'Styx canonical JSON and deterministic CBOR (libs/Styx/Styx/Illias/JSON/README.md); WWCP POI 3 SPECIFICATION.md section 1',
        'JSON text read as POI reads what it hashes (decimals as decimals, strings as strings), written as canonical JSON and as deterministic CBOR; and JSON text a reader must refuse.',
        { vectors: ids(vectors, 'canonical'), invalidInputs: ids(invalidInputs, 'canonical (invalid)'), invalidUTF8Inputs: ids(invalidUTF8Inputs, 'canonical (invalid UTF-8)') });

}


export { canonicalVectors };
