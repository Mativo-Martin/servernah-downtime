import {
  requireSafeHref,
  sanitizeText,
  validateEmailAddress,
  validatePhoneNumber,
} from '@/lib/security/xss';

export type SupportChannelKind = 'email' | 'phone';

export interface SupportChannel {
  id: string;
  kind: SupportChannelKind;
  label: string;
  href: string;
}

export interface MaintenancePageConfig {
  brandName: string;
  brandTagline: string;
  statusLabel: string;
  eyebrow: string;
  title: string;
  message: string;
  supportHeading: string;
  refreshLabel: string;
  refreshNote: string;
  footerText: string;
  supportChannels: readonly SupportChannel[];
}

function createEmailChannel(id: string, email: string): SupportChannel {
  const validEmail = validateEmailAddress(email);
  return {
    id: sanitizeText(id, { maxLength: 40 }),
    kind: 'email',
    label: validEmail,
    href: requireSafeHref(`mailto:${validEmail}`, { allowedProtocols: ['mailto:'] }, 'support email'),
  };
}

function createPhoneChannel(id: string, phone: string): SupportChannel {
  const validPhone = validatePhoneNumber(phone);
  return {
    id: sanitizeText(id, { maxLength: 40 }),
    kind: 'phone',
    label: validPhone,
    href: requireSafeHref(`tel:${validPhone}`, { allowedProtocols: ['tel:'] }, 'support phone'),
  };
}

/**
 * Validated, sanitized configuration for the Servernah maintenance page.
 */
export function getMaintenanceConfig(): MaintenancePageConfig {
  return {
    brandName: sanitizeText('Servernah', { maxLength: 64 }),
    brandTagline: sanitizeText('Servernah by Atlancis', { maxLength: 80 }),
    statusLabel: sanitizeText('Out of Service', { maxLength: 48 }),
    eyebrow: sanitizeText('Service Maintenance', { maxLength: 64 }),
    title: sanitizeText('We’ll be back soon', { maxLength: 100 }),
    message: sanitizeText(
      'We’re sorry for the inconvenience. Servernah is temporarily out of service while our team completes essential maintenance to keep your services fast, reliable, and secure.',
      { maxLength: 400 },
    ),
    supportHeading: sanitizeText('Support contact', { maxLength: 64 }),
    refreshLabel: sanitizeText('Refresh page', { maxLength: 48 }),
    refreshNote: sanitizeText('Thank you for your patience while we wrap up.', { maxLength: 160 }),
    footerText: sanitizeText('Servernah by Atlancis · Enterprise Cloud Services', { maxLength: 120 }),
    supportChannels: [
      createEmailChannel('cloud-email', 'cloud@servernah.com'),
      createEmailChannel('atlancis-email', 'info@atlancis.com'),
      createPhoneChannel('support-phone', '+254205132100'),
    ],
  };
}
