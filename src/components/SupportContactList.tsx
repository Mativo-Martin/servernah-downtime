import { MailIcon, PhoneIcon } from '@/components/icons';
import type { SupportChannel } from '@/lib/maintenance-config';
import { sanitizeHref } from '@/lib/security/xss';

export interface SupportContactListProps {
  channels: readonly SupportChannel[];
}

export function SupportContactList({ channels }: SupportContactListProps) {
  return (
    <ul className="contact-list" role="list">
      {channels.map((channel) => {
        const safeHref = sanitizeHref(channel.href, {
          allowedProtocols: ['mailto:', 'tel:', 'https:'],
        });
        if (!safeHref) {
          return null;
        }

        const Icon = channel.kind === 'phone' ? PhoneIcon : MailIcon;

        return (
          <li key={channel.id} className="contact-item">
            <a className="support-link" href={safeHref}>
              <Icon className="contact-icon" />
              <span>{channel.label}</span>
            </a>
          </li>
        );
      })}
    </ul>
  );
}
