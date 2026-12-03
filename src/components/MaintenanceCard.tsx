import Image from 'next/image';
import { PhoneIcon, WrenchIcon } from '@/components/icons';
import { RefreshButton } from '@/components/RefreshButton';
import { SupportContactList } from '@/components/SupportContactList';
import type { MaintenancePageConfig } from '@/lib/maintenance-config';

export interface MaintenanceCardProps {
  config: MaintenancePageConfig;
}

export function MaintenanceCard({ config }: MaintenanceCardProps) {
  return (
    <main className="card" aria-labelledby="page-title">
      <div className="card-accent" aria-hidden="true" />

      <div className="card-body">
        <header className="brand-header">
          <div className="brand-logo-wrap">
            <Image
              className="brand-logo"
              src="/images/servernah-logo.png"
              alt={config.brandTagline}
              width={501}
              height={133}
              preload
            />
          </div>

          <div className="status-badge">
            <span className="status-dot" aria-hidden="true" />
            <WrenchIcon className="status-icon" />
            <span>{config.statusLabel}</span>
          </div>
        </header>

        <section className="hero" aria-labelledby="page-title">
          <p className="hero-eyebrow">{config.eyebrow}</p>
          <h1 id="page-title">{config.title}</h1>
          <p className="apology">{config.message}</p>
        </section>

        <div className="details-container">
          <section className="info-tile" aria-labelledby="support-heading">
            <div className="info-header">
              <PhoneIcon className="info-icon" />
              <h2 id="support-heading">{config.supportHeading}</h2>
            </div>

            <SupportContactList channels={config.supportChannels} />
          </section>
        </div>

        <div className="actions">
          <RefreshButton label={config.refreshLabel} />
          <p className="actions-note">{config.refreshNote}</p>
        </div>
      </div>
    </main>
  );
}
