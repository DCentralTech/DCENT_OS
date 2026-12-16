import React from 'react';
import { useMinerStore } from '../../store/miner';
import { MODE_DESCRIPTIONS } from '../../utils/constants';
import { useModeNavigation } from '../../hooks/useModeNavigation';
import type { OperatingMode } from '../../api/types';

import { effectiveMode, heatingAvailability, heatingBlockReason } from '../../utils/platformCapabilities';

const MODES: OperatingMode[] = ['heater', 'standard', 'hacker'];

export function ModePillSwitch() {
  const currentMode = useMinerStore(effectiveMode);
  const heating = useMinerStore(heatingAvailability);
  const blockReason = useMinerStore(heatingBlockReason);
  const reasonId = React.useId();
  const { switchMode, switchingMode } = useModeNavigation();

  return (
    <div className="mode-pill-switch" role="group" aria-label="Dashboard mode switcher">
      {MODES.map(mode => {
        const isActive = currentMode === mode;
        const info = MODE_DESCRIPTIONS[mode];
        const isBusy = switchingMode === mode;

        return (
          <button
            key={mode}
            className={`mode-pill-btn ${isActive ? 'active' : ''}`}
            onClick={() => { void switchMode(mode); }}
            aria-pressed={isActive}
            disabled={switchingMode !== null || (mode === 'heater' && heating !== 'available')}
            aria-describedby={mode === 'heater' && heating === 'unavailable' ? reasonId : undefined}
            title={`${info.title}: ${info.subtitle}`}
          >
            {isBusy ? '...' : info.title}
          </button>
        );
      })}
      {heating === 'unavailable' && <small id={reasonId} style={{ flexBasis: '100%', textAlign: 'center' }}>{blockReason}</small>}
    </div>
  );
}
