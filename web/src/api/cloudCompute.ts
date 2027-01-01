import { apiRequest, SESSION_ENDED_EVENT } from './client';

export type WorkspacePhase = 'asleep' | 'restoring' | 'resume_fallback' | 'reconnecting' | 'ready' | 'idle_grace' | 'save_drain';
export type ComputeAction =
  | { action: 'wake'; capCredits: number }
  | { action: 'sleep' }
  | { action: 'handoff'; sponsorId: string; capCredits: number };

export interface Sponsor {
  id: string;
  name: string;
  /** Sent only for sponsors the viewer may see the balance of (never for someone else's current sponsorship). */
  balanceCredits?: number;
}

export interface CloudComputeStatus {
  home: { online: boolean; arch: 'arm64' | 'x86_64'; lease: 'active' | 'standby' } | null;
  workspace: {
    phase: WorkspacePhase;
    billing: 'charging' | 'free' | 'updating';
    saveReason: 'requested' | 'cap_reached' | 'access_revoked' | null;
    revision: string;
    currentSponsor: Sponsor | null;
    eligibleSponsors: Sponsor[];
    viewerBalanceCredits: number;
    capCredits: number | null;
    remainingCredits: number | null;
    freeUntil: string | null;
    manifestRev: number | null;
    checkpointFailed: boolean;
    canWake: boolean;
    canSleep: boolean;
    canExport?: boolean;
    canHandoff: boolean;
    receipt: {
      generation: number;
      readySeconds: number;
      charges: number;
      viewerCharges?: number;
      free: { kind: 'idle_grace' | 'outage' | 'save_drain'; seconds: number }[];
    } | null;
  } | null;
}

const endpoint = '/v1/cloud-compute';
export const cloudComputeApi = {
  exportFiles: async (revision: string) => {
    const response = await fetch(`${endpoint}/export`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-BP-CSRF': '1' },
      body: JSON.stringify({ revision }),
    });
    if (!response.ok) {
      // The server says why (the save succeeded meanwhile, the session changed): pass that on.
      let message = 'The export failed. Check that the workspace is still reachable and try again.';
      try {
        const parsed = (await response.json()) as { error?: { message?: string } };
        if (response.status === 409 && parsed.error?.message) message = parsed.error.message;
      } catch {
        // keep the fallback
      }
      if (response.status === 401) window.dispatchEvent(new Event(SESSION_ENDED_EVENT));
      throw new Error(message);
    }
    return response.blob();
  },
  status: (signal: AbortSignal) => apiRequest<CloudComputeStatus>(endpoint, { signal }),
  act: (action: ComputeAction, revision: string) =>
    apiRequest<CloudComputeStatus>(endpoint, { method: 'POST', body: { ...action, revision } }),
};
