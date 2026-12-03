import { NextRequest, NextResponse } from 'next/server';
import { buildCspHeader, generateCspNonce } from '@/lib/security/csp';

/**
 * Generates a per-request cryptographic CSP nonce and injects Content-Security-Policy
 * onto both the incoming request headers (for Next.js SSR) and the outgoing response.
 */
export function proxy(request: NextRequest): NextResponse {
  const nonce = generateCspNonce();
  const cspHeader = buildCspHeader(nonce);

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', cspHeader);

  const response = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  response.headers.set('Content-Security-Policy', cspHeader);
  return response;
}

export const config = {
  matcher: [
    {
      source: '/((?!api|_next/static|_next/image|images/|icons/|favicon\\.ico|icon\\.svg|apple-icon\\.png|manifest\\.webmanifest).*)',
      missing: [
        { type: 'header', key: 'next-router-prefetch' },
        { type: 'header', key: 'purpose', value: 'prefetch' },
      ],
    },
  ],
};
