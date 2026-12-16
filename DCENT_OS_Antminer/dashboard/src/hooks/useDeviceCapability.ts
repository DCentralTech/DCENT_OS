import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client';
import type { DeviceCapabilityDescriptor } from '../api/generated/capability';
import {
  platformGateFromDeviceCapability,
  type PlatformGate,
} from '../utils/platformCapabilities';

export interface DeviceCapabilityState extends PlatformGate {
  descriptor: DeviceCapabilityDescriptor | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
}

function isValidDeviceCapabilityDescriptor(value: unknown): value is DeviceCapabilityDescriptor {
  if (!value || typeof value !== 'object') return false;
  const d = value as Partial<DeviceCapabilityDescriptor>;
  return (
    typeof d.family === 'string' &&
    typeof d.support === 'string' &&
    Boolean(d.identity && typeof d.identity === 'object' && typeof d.identity.confidence === 'string') &&
    Boolean(d.board && typeof d.board === 'object') &&
    Boolean(d.controlBoard && typeof d.controlBoard === 'object') &&
    Array.isArray(d.controllers) &&
    Boolean(d.power && typeof d.power === 'object') &&
    Boolean(d.failSafe && typeof d.failSafe === 'object')
  );
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim()) {
    return error.message;
  }
  return 'failed to load device capability descriptor';
}

export function useDeviceCapability(fallbackPlatformKey?: string): DeviceCapabilityState {
  const mounted = useRef(true);
  const [descriptor, setDescriptor] = useState<DeviceCapabilityDescriptor | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      mounted.current = false;
    };
  }, []);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const next = await api.getDeviceCapability();
      if (!mounted.current) return;
      if (!isValidDeviceCapabilityDescriptor(next)) {
        setDescriptor(null);
        setError('invalid device capability descriptor');
        return;
      }
      setDescriptor(next);
      setError(null);
    } catch (err) {
      if (!mounted.current) return;
      setDescriptor(null);
      setError(errorMessage(err));
    } finally {
      if (mounted.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const gate = useMemo(
    () => platformGateFromDeviceCapability(descriptor, fallbackPlatformKey),
    [descriptor, fallbackPlatformKey],
  );

  return {
    ...gate,
    descriptor,
    loading,
    error,
    refresh,
  };
}
