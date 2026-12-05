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

import { fromBase45 } from '../lib/crypto.mjs';
import { anchor } from '../lib/config.mjs';
import { ids, vectorFile } from '../lib/io.mjs';


// =====================================================================================================================
//  2. Base64 and Base45
// =====================================================================================================================

function encodingVectors() {

    const base64 = [
        { id: 'base64-1', description: 'Three bytes, no padding.',                           text: 'AAEC', hex: '000102' },
        { id: 'base64-2', description: 'One byte, two padding characters.',                  text: 'AA==', hex: '00' },
        { id: 'base64-3', description: 'Two bytes, one padding character.',                  text: 'AQI=', hex: '0102' },
    ];
    const base64Invalid = [
        { id: 'base64-invalid-1', description: 'Padding bits that are not zero: not the canonical encoding of any bytes (RFC 4648, 3.5).', text: 'AB==' },
        { id: 'base64-invalid-2', description: 'Without its padding.',                         text: 'AA' },
        { id: 'base64-invalid-3', description: 'The URL alphabet (RFC 4648, 5) is another encoding.', text: 'A-B_' },
        { id: 'base64-invalid-4', description: 'Whitespace within.',                           text: 'AA E' },
    ];

    // RFC 9285, section 4.
    const base45 = [
        { id: 'base45-rfc9285-1', description: 'RFC 9285, 4.3: "AB".',       text: 'BB8',          hex: Buffer.from('AB').toString('hex') },
        { id: 'base45-rfc9285-2', description: 'RFC 9285, 4.3: "Hello!!".',  text: '%69 VD92EX0',  hex: Buffer.from('Hello!!').toString('hex') },
        { id: 'base45-rfc9285-3', description: 'RFC 9285, 4.3: "base-45".',  text: 'UJCLQE7W581',  hex: Buffer.from('base-45').toString('hex') },
        { id: 'base45-rfc9285-4', description: 'RFC 9285, 4.4: "ietf!".',    text: 'QED8WEX0',     hex: Buffer.from('ietf!').toString('hex') },
    ];
    const base45Invalid = [
        { id: 'base45-invalid-1', description: 'RFC 9285, 6: "GGW" decodes to 65535 + 1, more than two bytes hold.', text: 'GGW' },
        { id: 'base45-invalid-2', description: 'A lowercase letter is no Base45 character.',                         text: 'bb8' },
        { id: 'base45-invalid-3', description: 'One character alone encodes nothing.',                               text: 'BB8A' },
    ];

    for (const vector of [ ...base45 ])
        anchor(`Base45 ${vector.text}`, fromBase45(vector.text).toString('hex'), vector.hex);

    return vectorFile(
        'RFC 4648 Base64 (canonical: padding, zero padding bits) as POI reads keys and signature values; RFC 9285 Base45 as the QR code of a trust anchor holds its CBOR',
        'Text decoded to bytes, and text a reader must refuse.',
        { base64: ids(base64, 'base64'), base64Invalid: ids(base64Invalid, 'base64 (invalid)'), base45: ids(base45, 'base45'), base45Invalid: ids(base45Invalid, 'base45 (invalid)') });

}


export { encodingVectors };
