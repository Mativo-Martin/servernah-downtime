'use client';

import { RefreshIcon } from '@/components/icons';

export interface RefreshButtonProps {
  label: string;
}

export function RefreshButton({ label }: RefreshButtonProps) {
  return (
    <button
      type="button"
      className="retry-btn"
      onClick={() => {
        window.location.reload();
      }}
    >
      <RefreshIcon className="retry-icon" />
      <span>{label}</span>
    </button>
  );
}
