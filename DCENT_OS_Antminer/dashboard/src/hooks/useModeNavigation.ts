import { useCallback, useState } from 'react';
import { api } from '../api/client';
import type { OperatingMode } from '../api/types';
import { useMinerStore } from '../store/miner';
import { effectiveMode, heatingAvailability, heatingBlockReason } from '../utils/platformCapabilities';

function canSelectMode(mode: OperatingMode) {
  if (mode !== 'heater') return true;
  const current = useMinerStore.getState();
  const heating = heatingAvailability(current);
  const reason = heatingBlockReason(current);
  if (reason) current.addToast(reason, 'warning');
  return heating === 'available';
}

export function useModeNavigation() {
  const mode = useMinerStore(effectiveMode);
  const currentPage = useMinerStore(s => s.currentPage);
  const taskHandoff = useMinerStore(s => s.taskHandoff);
  const [switchingMode, setSwitchingMode] = useState<OperatingMode | null>(null);

  const switchMode = useCallback(async (nextMode: OperatingMode, targetPage?: string) => {
    if (switchingMode) {
      return false;
    }

    const current = useMinerStore.getState();
    if (!canSelectMode(nextMode)) return false;
    if (current.mode === nextMode) {
      if (!targetPage) {
        useMinerStore.getState().clearTaskHandoff();
      }
      if (targetPage) {
        useMinerStore.getState().setCurrentPage(targetPage);
      }
      return true;
    }

    setSwitchingMode(nextMode);
    try {
      await api.updateConfig({ mode: { active: nextMode } });
      if (useMinerStore.getState().statusEpoch !== current.statusEpoch || !canSelectMode(nextMode)) return false;
      useMinerStore.getState().setMode(nextMode);
      if (!targetPage) {
        useMinerStore.getState().clearTaskHandoff();
      }
      if (targetPage) {
        useMinerStore.getState().setCurrentPage(targetPage);
      }
      return true;
    } catch {
      useMinerStore.getState().addToast('Failed to switch dashboard mode', 'error');
      return false;
    } finally {
      setSwitchingMode(null);
    }
  }, [switchingMode]);

  const startTaskHandoff = useCallback(async (
    nextMode: OperatingMode,
    targetPage: string,
    options?: { returnMode?: OperatingMode; returnPage?: string; returnLabel?: string },
  ) => {
    useMinerStore.getState().setTaskHandoff({
      fromMode: options?.returnMode ?? mode,
      fromPage: options?.returnPage ?? currentPage,
      toMode: nextMode,
      toPage: targetPage,
      returnLabel: options?.returnLabel,
    });

    const success = await switchMode(nextMode, targetPage);
    if (!success) {
      useMinerStore.getState().clearTaskHandoff();
    }
    return success;
  }, [currentPage, mode, switchMode]);

  const returnFromTaskHandoff = useCallback(async () => {
    if (!taskHandoff) {
      return false;
    }

    const state = useMinerStore.getState();
    if (effectiveMode({ ...state, mode: taskHandoff.fromMode }) !== taskHandoff.fromMode) {
      const reason = heatingBlockReason(state);
      if (reason) state.addToast(reason, 'warning');
      state.setCurrentPage(state.navState[effectiveMode(state)]);
      state.clearTaskHandoff();
      return true;
    }
    const success = await switchMode(taskHandoff.fromMode, taskHandoff.fromPage);
    if (success) {
      useMinerStore.getState().clearTaskHandoff();
    }
    return success;
  }, [switchMode, taskHandoff]);

  return { switchMode, startTaskHandoff, returnFromTaskHandoff, switchingMode, taskHandoff };
}
