import { connection } from 'next/server';
import { BackgroundBackdrop } from '@/components/BackgroundBackdrop';
import { MaintenanceCard } from '@/components/MaintenanceCard';
import { getMaintenanceConfig } from '@/lib/maintenance-config';

export default async function HomePage() {
  // Opt into dynamic SSR so proxy-generated CSP nonces apply per request.
  await connection();
  const config = getMaintenanceConfig();

  return (
    <div className="page-shell">
      <BackgroundBackdrop />
      <MaintenanceCard config={config} />
      <footer className="page-footer">
        <p>{config.footerText}</p>
      </footer>
    </div>
  );
}
