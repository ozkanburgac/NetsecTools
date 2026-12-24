import React, { createContext, useContext, useState, useEffect, useCallback, useMemo } from 'react';

export interface CorporateTenant {
  id: string;
  name: string;
  industry: string;
  slaTier: string;
  primaryContact: string;
  environment: string;
  createdAt?: string;
}

interface TenantContextValue {
  tenants: CorporateTenant[];
  selectedTenantId: string; // 'all' or specific tenant id
  selectedTenant: CorporateTenant | null;
  setSelectedTenantId: (id: string) => void;
  refreshTenants: () => Promise<void>;
  loading: boolean;
}

const STORAGE_KEY = 'netsec_active_tenant_id_v1';

const TenantContext = createContext<TenantContextValue>({
  tenants: [],
  selectedTenantId: 'all',
  selectedTenant: null,
  setSelectedTenantId: () => {},
  refreshTenants: async () => {},
  loading: false,
});

export const TenantProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [tenants, setTenants] = useState<CorporateTenant[]>([]);
  const [selectedTenantId, setSelectedTenantIdState] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_KEY) || 'all';
    } catch {
      return 'all';
    }
  });
  const [loading, setLoading] = useState(true);

  const refreshTenants = useCallback(async () => {
    try {
      const res = await fetch('/api/tenants');
      if (res.ok) {
        const data = await res.json();
        const list: CorporateTenant[] = Array.isArray(data?.tenants) ? data.tenants : [];
        setTenants(list);
      }
    } catch {
      // keep existing state silently
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshTenants();
  }, [refreshTenants]);

  const setSelectedTenantId = useCallback((id: string) => {
    const clean = id || 'all';
    setSelectedTenantIdState(clean);
    try {
      localStorage.setItem(STORAGE_KEY, clean);
    } catch {}
  }, []);

  const selectedTenant = useMemo(() => {
    if (selectedTenantId === 'all') return null;
    return tenants.find((t) => t.id === selectedTenantId) || null;
  }, [tenants, selectedTenantId]);

  const value = useMemo(
    () => ({
      tenants,
      selectedTenantId,
      selectedTenant,
      setSelectedTenantId,
      refreshTenants,
      loading,
    }),
    [tenants, selectedTenantId, selectedTenant, setSelectedTenantId, refreshTenants, loading]
  );

  return <TenantContext.Provider value={value}>{children}</TenantContext.Provider>;
};

export function useTenant() {
  return useContext(TenantContext);
}
