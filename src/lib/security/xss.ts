/**
 * XSS prevention, output escaping, and strict input validation utilities.
 */

export class SecurityValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecurityValidationError';
  }
}

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
  '/': '&#x2F;',
};

const HTML_ESCAPE_RE = /[&<>"'`/]/g;

// ASCII C0/C1 control chars (optionally preserving \t \n \r) + Unicode bidi override chars.
const CONTROL_AND_BIDI_NO_NL_RE =
  /[\u0000-\u001F\u007F-\u009F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const CONTROL_AND_BIDI_ALLOW_NL_RE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const PHONE_RE = /^\+?[0-9][0-9\s()-]{5,22}[0-9]$/;

export const DEFAULT_ALLOWED_URL_PROTOCOLS = ['https:', 'mailto:', 'tel:'] as const;

/**
 * Escapes special HTML characters for safe interpolation into HTML or attributes.
 */
export function escapeHtml(value: string): string {
  return String(value).replace(HTML_ESCAPE_RE, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

/**
 * Strips dangerous control and bidirectional override characters from text.
 */
export function stripControlAndBidiChars(value: string, allowNewlines = false): string {
  const pattern = allowNewlines ? CONTROL_AND_BIDI_ALLOW_NL_RE : CONTROL_AND_BIDI_NO_NL_RE;
  return value.replace(pattern, '');
}

export interface SanitizeTextOptions {
  maxLength?: number;
  allowNewlines?: boolean;
  fallback?: string;
}

/**
 * Validates and normalizes untrusted plain text input.
 */
export function sanitizeText(value: unknown, options: SanitizeTextOptions = {}): string {
  const { maxLength = 500, allowNewlines = false, fallback = '' } = options;

  if (typeof value !== 'string') {
    return fallback;
  }

  let cleaned = stripControlAndBidiChars(value, allowNewlines);
  cleaned = allowNewlines
    ? cleaned.replace(/[^\S\r\n]+/g, ' ').replace(/\r\n?/g, '\n').trim()
    : cleaned.replace(/\s+/g, ' ').trim();

  if (cleaned.length > maxLength) {
    cleaned = cleaned.slice(0, maxLength).trim();
  }

  return cleaned || fallback;
}

export interface SanitizeHrefOptions {
  allowedProtocols?: readonly string[];
  allowRelative?: boolean;
}

/**
 * Validates and normalizes a URL for safe use in `href` / `src` attributes.
 * Blocks `javascript:`, `vbscript:`, `data:`, `file:`, protocol-relative URLs,
 * control characters, and embedded credentials. Returns `null` when unsafe.
 */
export function sanitizeHref(
  rawUrl: unknown,
  options: SanitizeHrefOptions = {},
): string | null {
  if (typeof rawUrl !== 'string') {
    return null;
  }

  const {
    allowedProtocols = DEFAULT_ALLOWED_URL_PROTOCOLS,
    allowRelative = false,
  } = options;

  // Reject any control/bidi characters or surrounding obfuscation before parsing.
  if (CONTROL_AND_BIDI_NO_NL_RE.test(rawUrl)) {
    return null;
  }

  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return null;
  }

  // Allow strictly same-origin single-slash relative paths when opted in.
  if (trimmed.startsWith('/')) {
    if (!allowRelative || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
      return null;
    }
    return trimmed;
  }

  // Reject protocol-relative or backslash-obfuscated URLs.
  if (trimmed.startsWith('//') || trimmed.startsWith('\\')) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (!allowedProtocols.includes(parsed.protocol)) {
    return null;
  }

  if (parsed.username || parsed.password) {
    return null;
  }

  if (parsed.protocol === 'mailto:') {
    // Disallow query parameters on mailto to prevent header/subject injection unless clean.
    if (parsed.search || parsed.hash) {
      return null;
    }
    const email = parsed.pathname.trim();
    if (!EMAIL_RE.test(email)) {
      return null;
    }
    return `mailto:${email}`;
  }

  if (parsed.protocol === 'tel:') {
    if (parsed.search || parsed.hash) {
      return null;
    }
    const phone = parsed.pathname.trim();
    if (!PHONE_RE.test(phone)) {
      return null;
    }
    // Canonicalize spaces out of tel: URI while keeping leading + and digits.
    const normalizedPhone = phone.replace(/[\s()-]/g, '');
    return `tel:${normalizedPhone}`;
  }

  return parsed.toString();
}

/**
 * Validates a URL and throws `SecurityValidationError` if it is unsafe.
 */
export function requireSafeHref(
  rawUrl: unknown,
  options: SanitizeHrefOptions = {},
  label = 'URL',
): string {
  const sanitized = sanitizeHref(rawUrl, options);
  if (!sanitized) {
    throw new SecurityValidationError(`Invalid or unsafe ${label}`);
  }
  return sanitized;
}

/**
 * Validates an email address string and returns it trimmed, or throws.
 */
export function validateEmailAddress(value: unknown): string {
  const cleaned = sanitizeText(value, { maxLength: 254 });
  if (!EMAIL_RE.test(cleaned)) {
    throw new SecurityValidationError('Invalid email address');
  }
  return cleaned;
}

/**
 * Validates a phone number string and returns it trimmed, or throws.
 */
export function validatePhoneNumber(value: unknown): string {
  const cleaned = sanitizeText(value, { maxLength: 32 });
  if (!PHONE_RE.test(cleaned)) {
    throw new SecurityValidationError('Invalid phone number');
  }
  return cleaned;
}
