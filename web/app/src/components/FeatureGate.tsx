import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getStorageSettings } from '@/api/storage';
import { StorageCard } from './StorageCard';

export type StoredFeature = 'logs' | 'audit';

/**
 * Whether this node keeps logs / audit records (set on those pages). A node
 * without the storage settings (older version) always keeps logs and has
 * no audit.
 */
export function useStoredFeatures() {
  const q = useQuery({ queryKey: ['storageSettings'], queryFn: getStorageSettings, retry: false, staleTime: 30_000 });
  if (q.isError) return { loaded: true, logs: true, audit: false };
  return { loaded: !!q.data, logs: !!q.data?.logs.enabled, audit: !!q.data?.audit.enabled };
}

/** The page of a stored feature; while it is off, its storage settings to turn it on. */
export default function FeatureGate({ feature, children }: { feature: StoredFeature; children: ReactNode }) {
  const f = useStoredFeatures();
  if (!f.loaded) return null;
  if (f[feature]) return <>{children}</>;
  return (
    <div className="hy-page" data-testid={`feature-off-${feature}`}>
      <StorageCard kind={feature} />
    </div>
  );
}
