import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cloudComputeApi } from '../api/cloudCompute';
import { sandboxCompute } from '../data/cloudComputeSandbox';
import { CloudCompute } from '../views/workspace/CloudCompute';

describe('Cloud compute', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('confirms the cap before wake and shows that restore is free', () => {
    render(<CloudCompute sandbox />);
    expect(screen.getByText('Included in your seat')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Wake workspace' }));
    const form = screen.getByRole('form', { name: 'Confirm workspace action' });
    expect(within(form).getByText('30m 00s of ready time at this rate')).toBeVisible();
    const cap = within(form).getByRole('spinbutton', { name: 'Spend cap (credits)' });
    fireEvent.change(cap, { target: { value: '451' } });
    expect(within(form).getByRole('button', { name: 'Confirm wake' })).toBeDisabled();
    fireEvent.change(cap, { target: { value: '20' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Confirm wake' }));
    expect(screen.getByText(/0 credits while restoring/)).toBeVisible();
    act(() => vi.advanceTimersByTime(4_000));
    expect(screen.getByText('Ready', { exact: true })).toBeVisible();
  });

  it('shows the proposed sponsor and records free saving in the receipt', () => {
    render(<CloudCompute sandbox />);
    fireEvent.click(screen.getByRole('button', { name: 'Wake workspace' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm wake' }));
    act(() => vi.advanceTimersByTime(4_000));
    fireEvent.click(screen.getByRole('button', { name: 'Change sponsor' }));
    expect(screen.getByRole('button', { name: 'Confirm handoff' })).toBeDisabled();
    fireEvent.click(screen.getByRole('radio', { name: /AdvancedElectronicsAndPrototypeValidationLaboratory/ }));
    expect(screen.getByText(/880 credits available/)).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm handoff' }));
    expect(screen.getByText('AdvancedElectronicsAndPrototypeValidationLaboratory · Engineering')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Sleep workspace' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm sleep' }));
    expect(screen.getByText(/Up to 60 seconds, at 0 credits/)).toBeVisible();
    act(() => vi.advanceTimersByTime(4_000));
    expect(screen.getByRole('heading', { name: 'Session receipt' })).toBeVisible();
    expect(screen.getByText('0m 04s · 0 credits')).toBeVisible();
  });
});

describe('Live workspace status', () => {
  it('hides stale sponsor terms and disables wake when billing is updating', async () => {
    const status = sandboxCompute();
    if (!status.workspace) throw new Error('Missing workspace fixture');
    status.workspace.billing = 'updating';
    status.workspace.currentSponsor = status.workspace.eligibleSponsors[1];
    status.workspace.capCredits = 20;
    const request = vi.spyOn(cloudComputeApi, 'status').mockResolvedValue(status);
    try {
      render(<CloudCompute sandbox={false} />);
      expect(await screen.findByText(/Updating billing status/)).toBeVisible();
      expect(screen.queryByText(/AdvancedElectronicsAndPrototypeValidationLaboratory/)).not.toBeInTheDocument();
      expect(screen.queryByText('Session cap')).not.toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Wake workspace' })).not.toBeInTheDocument();
    } finally {
      request.mockRestore();
    }
  });
});

it('shows the free idle window using the server deadline', async () => {
  const status = sandboxCompute();
  if (!status.workspace) throw new Error('Missing workspace fixture');
  const now = Date.now();
  status.workspace.phase = 'idle_grace';
  status.workspace.freeUntil = new Date(now + 600_000).toISOString();
  const time = vi.spyOn(Date, 'now').mockReturnValue(now);
  const request = vi.spyOn(cloudComputeApi, 'status').mockResolvedValue(status);
  try {
    render(<CloudCompute sandbox={false} />);
    expect(await screen.findByText('10m 00s left')).toBeVisible();
    expect(screen.getByText(/0 credits during the 10-minute idle grace/)).toBeVisible();
  } finally {
    request.mockRestore();
    time.mockRestore();
  }
});
