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

// ---- XML as the calibration certificates of the PTB need it (concepts/QIDigital.md 3.4 of WWCP_POI) ----------------
//
// A reader of the XML a calibration certificate is - elements, attributes, text, character and entity references,
// CDATA, comments, the XML declaration; no document type declaration, nothing resolved - and Exclusive XML
// Canonicalization 1.0 without comments and without inclusive namespaces (http://www.w3.org/2001/10/xml-exc-c14n#),
// what an enveloped XML signature of DCC.NET and @vanaheimr/dcc signs. Zero dependencies, as the generator is.

import { fail } from './config.mjs';

const XML_NS = 'http://www.w3.org/XML/1998/namespace';
const ENTITIES = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

/** The text of character and entity references resolved, as XML 1.0 reads them. */
function resolveReferences(text, where) {
    return text.replace(/&(#x[0-9A-Fa-f]+|#[0-9]+|[A-Za-z]+);|&/gu, (whole, name) => {
        if (name === undefined)
            fail(`XML: a lone '&' ${where}`);
        if (name.startsWith('#x'))
            return String.fromCodePoint(parseInt(name.slice(2), 16));
        if (name.startsWith('#'))
            return String.fromCodePoint(parseInt(name.slice(1), 10));
        return ENTITIES[name] ?? fail(`XML: the entity '&${name};' ${where} is not one of XML`);
    });
}

const NAME = /^[A-Za-z_][\w.\-]*(?::[A-Za-z_][\w.\-]*)?/u;

/**
 * The XML of a text: its root element, of { type: 'element', qname, prefix, local, attributes, declarations, children,
 * parent, start, end } (attributes and namespace declarations in document order; start and end the offsets of the
 * element in the text, its line ends read as LF) and text nodes { type: 'text', value }. Line ends are read as XML 1.0 reads them.
 */
function parseXml(given) {

    // End-of-line handling (XML 1.0, 2.11): CR LF and a lone CR are read as LF. Offsets are those of this text.
    const text = given.replace(/\r\n?/gu, '\n');
    let at     = 0;

    const skipSpace = () => { while (at < text.length && ' \t\n'.includes(text[at])) at++; };
    const expect    = (literal) => { if (!text.startsWith(literal, at)) fail(`XML: '${literal}' expected at ${at}`); at += literal.length; };
    const name      = () => { const match = NAME.exec(text.slice(at, at + 256)); if (match === null) fail(`XML: a name expected at ${at}`); at += match[0].length; return match[0]; };

    if (text.startsWith('<?xml', at)) {
        const end = text.indexOf('?>', at);
        if (end < 0)
            fail('XML: an XML declaration without its end');
        at = end + 2;
    }

    const misc = () => {
        for (;;) {
            skipSpace();
            if (text.startsWith('<!--', at)) { const end = text.indexOf('-->', at); if (end < 0) fail('XML: a comment without its end'); at = end + 3; continue; }
            if (text.startsWith('<!', at))   fail('XML: a document type declaration, which a calibration certificate must not have');
            if (text.startsWith('<?', at))   fail('XML: a processing instruction, which a calibration certificate must not have');
            return;
        }
    };

    const element = (parent) => {
        const start = at;
        expect('<');
        const qname        = name();
        const attributes   = [];
        const declarations = new Map();
        for (;;) {
            const before = at;
            skipSpace();
            if (text.startsWith('/>', at) || text.startsWith('>', at))
                break;
            if (before === at)
                fail(`XML: white space expected before an attribute at ${at}`);
            const attribute = name();
            skipSpace(); expect('='); skipSpace();
            const quote = text[at];
            if (quote !== '"' && quote !== "'")
                fail(`XML: a quoted attribute value expected at ${at}`);
            const end = text.indexOf(quote, at + 1);
            if (end < 0 || text.slice(at + 1, end).includes('<'))
                fail(`XML: an attribute value without its end at ${at}`);
            // Attribute value normalization (XML 1.0, 3.3.3): white space characters as written become spaces.
            const value = resolveReferences(text.slice(at + 1, end).replace(/[\t\n]/gu, ' '), `in the attribute ${attribute}`);
            at = end + 1;
            if (attribute === 'xmlns')
                declarations.set('', value);
            else if (attribute.startsWith('xmlns:'))
                declarations.set(attribute.slice(6), value);
            else
                attributes.push({ qname: attribute, prefix: attribute.includes(':') ? attribute.split(':')[0] : undefined, local: attribute.split(':').pop(), value });
        }
        const node = { type: 'element', qname, prefix: qname.includes(':') ? qname.split(':')[0] : '', local: qname.split(':').pop(), attributes, declarations, children: [], parent, start };
        if (text.startsWith('/>', at)) {
            at += 2;
            node.end = at;
            return node;
        }
        expect('>');
        for (;;) {
            if (text.startsWith('</', at)) {
                at += 2;
                const closing = name();
                if (closing !== qname)
                    fail(`XML: the element ${qname} closed as ${closing}`);
                skipSpace(); expect('>');
                node.end = at;
                return node;
            }
            if (text.startsWith('<!--', at)) { const end = text.indexOf('-->', at); if (end < 0) fail('XML: a comment without its end'); at = end + 3; continue; }
            if (text.startsWith('<![CDATA[', at)) {
                const end = text.indexOf(']]>', at);
                if (end < 0)
                    fail('XML: a CDATA section without its end');
                node.children.push({ type: 'text', value: text.slice(at + 9, end) });
                at = end + 3;
                continue;
            }
            if (text.startsWith('<?', at))
                fail('XML: a processing instruction, which a calibration certificate must not have');
            if (text.startsWith('<', at)) {
                node.children.push(element(node));
                continue;
            }
            const end = text.indexOf('<', at);
            if (end < 0)
                fail(`XML: the element ${qname} without its end`);
            node.children.push({ type: 'text', value: resolveReferences(text.slice(at, end), `in the element ${qname}`) });
            at = end;
        }
    };

    misc();
    const root = element(undefined);
    misc();
    if (at !== text.length)
        fail(`XML: something after the root element at ${at}`);

    // Every prefix bound.
    const check = (node) => {
        for (const prefix of [ node.prefix, ...node.attributes.map(attribute => attribute.prefix) ])
            if (prefix !== undefined && prefix !== '' && namespaceOf(node, prefix) === undefined)
                fail(`XML: the prefix ${prefix} of ${node.qname} is bound to no namespace`);
        node.children.filter(child => child.type === 'element').forEach(check);
    };
    check(root);

    return root;

}

/** The namespace a prefix ('' the default one) is bound to at an element, or undefined. */
function namespaceOf(node, prefix) {
    if (prefix === 'xml')
        return XML_NS;
    for (let element = node; element !== undefined; element = element.parent)
        if (element.declarations.has(prefix))
            return element.declarations.get(prefix);
    return prefix === '' ? '' : undefined;
}

/** The elements of a node, its descendants included, in document order, of which a predicate holds. */
function elementsOf(node, predicate = () => true) {
    const found = [];
    const visit = (element) => {
        if (predicate(element))
            found.push(element);
        element.children.filter(child => child.type === 'element').forEach(visit);
    };
    visit(node);
    return found;
}

/** Whether an element is of a namespace and a local name. */
const isElement = (node, namespace, local) => node?.type === 'element' && node.local === local && namespaceOf(node, node.prefix) === namespace;

/** The text of an element: the values of its text nodes, its descendants included. */
const textOf = (node) => node.children.map(child => child.type === 'text' ? child.value : textOf(child)).join('');

const escapeText      = (text) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('\r', '&#xD;');
const escapeAttribute = (text) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;').replaceAll('\t', '&#x9;').replaceAll('\n', '&#xA;').replaceAll('\r', '&#xD;');
const ordinal         = (left, right) => left < right ? -1 : left > right ? 1 : 0;

/**
 * Exclusive XML Canonicalization 1.0 without comments and without inclusive namespaces of an element and what it holds,
 * an element the predicate omits left out with what it holds (an enveloped signature): the namespaces each element
 * visibly utilizes - its own prefix, the default one where it has none, the prefixes of its attributes - declared where
 * an element of the output does not declare them already so, in the order of their prefixes; its attributes in the
 * order of their namespace, then their local name; empty elements with an end tag; text escaped as C14N escapes it.
 */
function excC14n(node, omit = () => false) {

    const out = [];

    const visit = (element, rendered) => {

        if (omit(element))
            return;

        const utilized = new Set([ element.prefix ]);
        for (const attribute of element.attributes)
            if (attribute.prefix !== undefined)
                utilized.add(attribute.prefix);

        const declarations = [];
        const next         = new Map(rendered);
        for (const prefix of utilized) {
            if (prefix === 'xml')
                continue;
            const namespace = namespaceOf(element, prefix) ?? fail(`XML: the prefix ${prefix} is bound to no namespace`);
            const before    = rendered.has(prefix) ? rendered.get(prefix) : prefix === '' ? '' : undefined;
            if (before !== namespace) {
                declarations.push([ prefix, namespace ]);
                next.set(prefix, namespace);
            }
        }
        declarations.sort(([ left ], [ right ]) => ordinal(left, right));

        const attributes = element.attributes.map(attribute => ({ ...attribute, namespace: attribute.prefix === undefined ? '' : namespaceOf(element, attribute.prefix) }))
                                             .sort((left, right) => ordinal(left.namespace, right.namespace) || ordinal(left.local, right.local));

        out.push('<', element.qname);
        for (const [ prefix, namespace ] of declarations)
            out.push(prefix === '' ? ' xmlns="' : ` xmlns:${prefix}="`, escapeAttribute(namespace), '"');
        for (const attribute of attributes)
            out.push(' ', attribute.qname, '="', escapeAttribute(attribute.value), '"');
        out.push('>');

        for (const child of element.children)
            if (child.type === 'text')
                out.push(escapeText(child.value));
            else
                visit(child, next);

        out.push('</', element.qname, '>');

    };

    visit(node, new Map());
    return out.join('');

}


export { XML_NS, parseXml, namespaceOf, elementsOf, isElement, textOf, excC14n };
