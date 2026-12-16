import type { OperatingMode } from '../api/types';

// Dashboard preferences and wizard drafts use the old-readable view IDs.
export function savedDashboardMode(value: unknown): OperatingMode | null {
  if (typeof value !== 'string') return null;
  switch (value.trim().toLowerCase()) {
    case 'home':
    case 'heater':
    case 'space heater':
    case 'heating':
      return 'heater';
    case 'mining':
    case 'standard':
      return 'standard';
    case 'advanced':
    case 'hacker':
      return 'hacker';
    default:
      return null;
  }
}
