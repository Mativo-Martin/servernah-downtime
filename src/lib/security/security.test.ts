import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { buildCspHeader, generateCspNonce } from './csp.ts';
import { assertSafeXmlInput, parseSafeXml, validateSafeSvgXml } from './xml.ts';
import {
  SecurityValidationError,
  escapeHtml,
  requireSafeHref,
  sanitizeHref,
  sanitizeText,
  validateEmailAddress,
  validatePhoneNumber,
} from './xss.ts';

describe('XSS escaping and input validation', () => {
  it('escapes HTML special characters safely', () => {
    const payload = `<script>alert("xss" & '1' / \`2\`)</script>`;
    assert.equal(
      escapeHtml(payload),
      '&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;1&#39; &#x2F; &#96;2&#96;)&lt;&#x2F;script&gt;',
    );
  });

  it('strips control and bidi override characters in sanitizeText', () => {
    const dirty = '  Hello\u0000\u0007\u202E World\t\n!  ';
    assert.equal(sanitizeText(dirty), 'Hello World!');
    assert.equal(sanitizeText(123 as unknown, { fallback: 'safe' }), 'safe');
    assert.equal(sanitizeText('abcdef', { maxLength: 3 }), 'abc');
  });

  it('blocks dangerous URI schemes and obfuscated XSS hrefs', () => {
    const dangerousInputs = [
      'javascript:alert(1)',
      '  JaVaScRiPt:alert(1)',
      'java\tscript:alert(1)',
      'vbscript:msgbox(1)',
      'data:text/html,<script>alert(1)</script>',
      'file:///etc/passwd',
      '//evil.example.com/phish',
      'https://user:pass@example.com',
      'mailto:user@example.com?subject=hi%0aBcc:evil@example.com',
      'tel:+1234567?ext=1',
      '/relative-when-disallowed',
    ];

    for (const input of dangerousInputs) {
      assert.equal(sanitizeHref(input), null, `Expected unsafe href to be rejected: ${input}`);
    }
  });

  it('allows validated safe protocols and strict relative paths when opted in', () => {
    assert.equal(sanitizeHref('https://servernah.com/status'), 'https://servernah.com/status');
    assert.equal(sanitizeHref('mailto:cloud@servernah.com'), 'mailto:cloud@servernah.com');
    assert.equal(sanitizeHref('tel:+254 20 513 2100'), 'tel:+254205132100');
    assert.equal(sanitizeHref('/status', { allowRelative: true }), '/status');
    assert.equal(sanitizeHref('//evil.com', { allowRelative: true }), null);
    assert.throws(() => requireSafeHref('javascript:alert(1)'), SecurityValidationError);
  });

  it('validates email addresses and phone numbers strictly', () => {
    assert.equal(validateEmailAddress(' cloud@servernah.com '), 'cloud@servernah.com');
    assert.throws(() => validateEmailAddress('bad<script>@servernah.com'), SecurityValidationError);
    assert.equal(validatePhoneNumber('+254205132100'), '+254205132100');
    assert.throws(() => validatePhoneNumber('not-a-phone'), SecurityValidationError);
  });
});

describe('XXE-hardened XML parsing and SVG validation', () => {
  it('rejects classic XXE external entity payloads', () => {
    const xxePayload = `<?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE foo [
        <!ENTITY xxe SYSTEM "file:///etc/passwd">
      ]>
      <root>&xxe;</root>`;

    assert.throws(() => parseSafeXml(xxePayload), SecurityValidationError);
  });

  it('rejects parameter entities, Billion Laughs, XInclude, and stylesheet PIs', () => {
    const payloads = [
      '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><lolz>&lol2;</lolz>',
      '<!DOCTYPE foo SYSTEM "http://evil.example/dtd.dtd"><foo/>',
      '<root><xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///etc/passwd"/></root>',
      '<?xml-stylesheet type="text/xsl" href="http://evil.example/xss.xsl"?><root/>',
      '<root>%remote;</root>',
    ];

    for (const payload of payloads) {
      assert.throws(() => assertSafeXmlInput(payload), SecurityValidationError);
    }
  });

  it('does not expand entities when parsing safe XML', () => {
    const xml = '<message><text>Hello &customEntity; world</text></message>';
    const parsed = parseSafeXml<{ message: { text: string } }>(xml);
    assert.equal(parsed.message.text, 'Hello &customEntity; world');
  });

  it('rejects excessive XML nesting depth', () => {
    const deep = '<a>'.repeat(40) + 'x' + '</a>'.repeat(40);
    assert.throws(() => parseSafeXml(deep, { maxDepth: 10 }), SecurityValidationError);
  });

  it('rejects XSS vectors inside SVG XML while accepting the project SVG icon', () => {
    const xssSvgs = [
      '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><rect width="10" height="10"/></a></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>hi</div></foreignObject></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:url(https://evil.example/x)"/></svg>',
    ];

    for (const svg of xssSvgs) {
      assert.throws(() => validateSafeSvgXml(svg), SecurityValidationError);
    }

    const iconPath = path.resolve(process.cwd(), 'src/app/icon.svg');
    const iconSvg = fs.readFileSync(iconPath, 'utf8');
    const parsedIcon = validateSafeSvgXml(iconSvg);
    assert.ok('svg' in parsedIcon);
  });
});

describe('CSP nonce and policy builder', () => {
  it('generates distinct nonces and strict production CSP directives', () => {
    const nonceA = generateCspNonce();
    const nonceB = generateCspNonce();
    assert.notEqual(nonceA, nonceB);
    assert.ok(nonceA.length >= 20);

    const prodCsp = buildCspHeader(nonceA, { isDev: false });
    assert.match(prodCsp, new RegExp(`'nonce-${nonceA.replace(/[+/=]/g, '\\$&')}'`));
    assert.match(prodCsp, /'strict-dynamic'/);
    assert.match(prodCsp, /object-src 'none'/);
    assert.match(prodCsp, /base-uri 'none'/);
    assert.match(prodCsp, /frame-ancestors 'none'/);
    assert.doesNotMatch(prodCsp, /unsafe-eval/);
  });
});
