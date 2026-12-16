// @vitest-environment jsdom
import { afterEach, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MiningTrialNotice } from './MiningTrialNotice';

afterEach(cleanup);

it('shows the signed trial channel, exact board, limits and support route', () => {
  render(<MiningTrialNotice build={{ board_target: 'am2-s21plus-hydro-hv', channel: 'lab-preview',
    signature_state: 'verified' }} />);
  expect(screen.getByText('am2-s21plus-hydro-hv · lab-preview')).toBeTruthy();
  expect(screen.getByText(/cannot confirm this unit/)).toBeTruthy();
  expect(screen.getByText('dcent support bundle')).toBeTruthy();
  expect(screen.getByRole('link').getAttribute('href')).toBe('https://github.com/DCentralTech/DCENT_OS/issues');
});

it('shows an unverified build without borrowing a channel label', () => {
  render(<MiningTrialNotice build={{ board_target: 'amlogic-s23', channel: 'stable',
    signature_state: 'unverified' }} />);
  expect(screen.getByText('amlogic-s23 · Release channel unverified')).toBeTruthy();
});

it('does not infer an identity from a similar board string', () => {
  render(<MiningTrialNotice boardHint="am2-s21plus-hydro-unknown" />);
  expect(screen.queryByRole('complementary')).toBeNull();
});
