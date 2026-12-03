import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { SecurityValidationError, stripControlAndBidiChars } from './xss.ts';

/**
 * XXE-hardened XML parsing and SVG sanitization/validation utilities.
 *
 * Defenses:
 * 1. Rejects DOCTYPE, ENTITY, ELEMENT, ATTLIST, NOTATION declarations before parsing.
 * 2. Rejects SYSTEM / PUBLIC external identifiers and parameter entities (%name;).
 * 3. Rejects XInclude directives and xml-stylesheet processing instructions.
 * 4. Disables entity resolution (`processEntities: false`, `htmlEntities: false`) in `fast-xml-parser`.
 * 5. Enforces strict byte-size, node-count, and tree-depth limits against DoS.
 */

export interface SafeXmlOptions {
  maxBytes?: number;
  maxDepth?: number;
  maxNodes?: number;
}

const DEFAULT_MAX_BYTES = 256 * 1024;
const DEFAULT_MAX_DEPTH = 32;
const DEFAULT_MAX_NODES = 5000;

// Patterns blocked prior to XML parsing to guarantee zero DTD / XXE / XInclude processing.
const FORBIDDEN_XML_PATTERNS: ReadonlyArray<{ pattern: RegExp; reason: string }> = [
  { pattern: /<!DOCTYPE\b/i, reason: 'DOCTYPE declarations are forbidden' },
  { pattern: /<!ENTITY\b/i, reason: 'ENTITY declarations are forbidden (XXE defense)' },
  { pattern: /<!ELEMENT\b/i, reason: 'ELEMENT declarations are forbidden' },
  { pattern: /<!ATTLIST\b/i, reason: 'ATTLIST declarations are forbidden' },
  { pattern: /<!NOTATION\b/i, reason: 'NOTATION declarations are forbidden' },
  { pattern: /<\?xml-stylesheet\b/i, reason: 'xml-stylesheet processing instructions are forbidden' },
  { pattern: /<(?:\w+:)?include\b/i, reason: 'XInclude directives are forbidden' },
  { pattern: /http:\/\/www\.w3\.org\/2001\/XInclude/i, reason: 'XInclude namespace is forbidden' },
  { pattern: /%[A-Za-z_][\w.-]*;/, reason: 'XML parameter entities are forbidden' },
];

const DANGEROUS_SVG_TAGS = new Set([
  'script',
  'foreignobject',
  'iframe',
  'object',
  'embed',
  'applet',
  'base',
  'meta',
  'link',
  'handler',
  'set',
  'animate',
  'animatetransform',
  'animatemotion',
]);

const URI_ATTRIBUTE_NAMES = new Set([
  'href',
  'xlink:href',
  'src',
  'action',
  'formaction',
]);

/**
 * Validates raw XML string against XXE, DTD, XInclude, control chars, and size bounds.
 */
export function assertSafeXmlInput(rawXml: unknown, options: SafeXmlOptions = {}): string {
  if (typeof rawXml !== 'string') {
    throw new SecurityValidationError('XML input must be a string');
  }

  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const normalized = rawXml.replace(/^\uFEFF/, '').trim();

  if (!normalized) {
    throw new SecurityValidationError('XML input must not be empty');
  }

  if (Buffer.byteLength(normalized, 'utf8') > maxBytes) {
    throw new SecurityValidationError(`XML payload exceeds ${maxBytes} byte limit`);
  }

  // Reject NUL bytes or disallowed control chars (newlines and tabs are valid in XML).
  if (stripControlAndBidiChars(normalized, true) !== normalized) {
    throw new SecurityValidationError('XML input contains disallowed control characters');
  }

  for (const { pattern, reason } of FORBIDDEN_XML_PATTERNS) {
    if (pattern.test(normalized)) {
      throw new SecurityValidationError(`Unsafe XML rejected: ${reason}`);
    }
  }

  // Block any processing instruction other than the standard <?xml ... ?> prolog.
  const processingInstructions = normalized.match(/<\?[\s\S]*?\?>/g) ?? [];
  for (const pi of processingInstructions) {
    if (!/^<\?xml\s+/i.test(pi)) {
      throw new SecurityValidationError('Unsafe XML rejected: arbitrary processing instructions are forbidden');
    }
  }

  const validation = XMLValidator.validate(normalized, {
    allowBooleanAttributes: false,
  });

  if (validation !== true) {
    throw new SecurityValidationError(`Malformed XML: ${validation.err.msg}`);
  }

  return normalized;
}

function assertXmlTreeLimits(
  node: unknown,
  maxDepth: number,
  maxNodes: number,
): void {
  let nodeCount = 0;

  function visit(current: unknown, depth: number): void {
    if (depth > maxDepth) {
      throw new SecurityValidationError(`XML nesting exceeds maximum depth of ${maxDepth}`);
    }
    if (current === null || typeof current !== 'object') {
      return;
    }

    nodeCount += 1;
    if (nodeCount > maxNodes) {
      throw new SecurityValidationError(`XML structure exceeds maximum node count of ${maxNodes}`);
    }

    if (Array.isArray(current)) {
      for (const item of current) {
        visit(item, depth + 1);
      }
      return;
    }

    for (const value of Object.values(current as Record<string, unknown>)) {
      visit(value, depth + 1);
    }
  }

  visit(node, 0);
}

/**
 * Parses XML safely with external entity resolution and DTD processing disabled.
 */
export function parseSafeXml<T = Record<string, unknown>>(
  rawXml: unknown,
  options: SafeXmlOptions = {},
): T {
  const safeXml = assertSafeXmlInput(rawXml, options);
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;

  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    allowBooleanAttributes: false,
    // Explicitly disable entity resolution and HTML entity expansion (XXE / Billion Laughs defense).
    processEntities: false,
    htmlEntities: false,
    trimValues: true,
    parseAttributeValue: false,
    parseTagValue: false,
  });

  const parsed = parser.parse(safeXml) as T;
  assertXmlTreeLimits(parsed, maxDepth, maxNodes);
  return parsed;
}

function inspectSvgNode(node: unknown): void {
  if (node === null || typeof node !== 'object') {
    return;
  }

  if (Array.isArray(node)) {
    for (const item of node) {
      inspectSvgNode(item);
    }
    return;
  }

  for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
    if (key === '?xml' || key === '#text') {
      continue;
    }

    if (key.startsWith('@_')) {
      const attrName = key.slice(2).toLowerCase();
      const attrValue = String(value ?? '').trim();

      if (attrName.startsWith('on')) {
        throw new SecurityValidationError(`Unsafe SVG attribute rejected: ${attrName}`);
      }

      if (URI_ATTRIBUTE_NAMES.has(attrName)) {
        // Only allow same-document fragment references (#id) inside static SVG icons.
        if (attrValue && !/^#[A-Za-z_][\w.-]*$/.test(attrValue)) {
          throw new SecurityValidationError(
            `Unsafe SVG URI in attribute "${attrName}": external or script URIs are forbidden`,
          );
        }
      }

      if (attrName === 'style' && /(?:url\s*\(|expression\s*\(|@import)/i.test(attrValue)) {
        throw new SecurityValidationError('Unsafe SVG style attribute rejected');
      }

      continue;
    }

    const localTagName = (key.includes(':') ? key.split(':').pop() ?? key : key).toLowerCase();
    if (DANGEROUS_SVG_TAGS.has(localTagName)) {
      throw new SecurityValidationError(`Unsafe SVG element rejected: <${localTagName}>`);
    }

    inspectSvgNode(value);
  }
}

/**
 * Parses and validates an SVG XML asset, enforcing both XXE protections and SVG XSS filtering.
 */
export function validateSafeSvgXml(
  rawSvg: unknown,
  options: SafeXmlOptions = {},
): Record<string, unknown> {
  const parsed = parseSafeXml<Record<string, unknown>>(rawSvg, options);

  if (!parsed || typeof parsed !== 'object' || !('svg' in parsed)) {
    throw new SecurityValidationError('SVG asset must have a root <svg> element');
  }

  inspectSvgNode(parsed);
  return parsed;
}
