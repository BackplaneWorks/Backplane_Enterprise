import type { CloudComputeStatus, ComputeAction } from '../api/cloudCompute';

export function sandboxCompute(): CloudComputeStatus {
  return {
    home: { online: true, arch: 'arm64', lease: 'active' },
    workspace: {
      phase: 'asleep', billing: 'free', saveReason: null, revision: '0', currentSponsor: null,
      eligibleSponsors: [
        { id: 'personal', name: 'You', balanceCredits: 450 },
        { id: 'lab', name: 'AdvancedElectronicsAndPrototypeValidationLaboratory · Engineering', balanceCredits: 880 },
      ],
      viewerBalanceCredits: 450,
      capCredits: null, remainingCredits: null, freeUntil: null,
      manifestRev: 42, checkpointFailed: false,
      canWake: true, canSleep: false, canHandoff: false,
      receipt: null,
    },
  };
}

export function sandboxAction(status: CloudComputeStatus, action: ComputeAction): CloudComputeStatus {
  const workspace = status.workspace;
  if (!workspace) return status;
  const revision = String(Number(workspace.revision) + 1);
  switch (action.action) {
    case 'wake':
      return { ...status, workspace: {
        ...workspace, revision, phase: 'restoring', billing: 'free', saveReason: null, currentSponsor: workspace.eligibleSponsors[0],
        capCredits: action.capCredits, remainingCredits: action.capCredits,
        checkpointFailed: false, receipt: null, canWake: false, canSleep: true,
      } };
    case 'sleep':
      return { ...status, workspace: {
        ...workspace, revision, phase: 'save_drain', billing: 'free', saveReason: 'requested', canSleep: false, canHandoff: false,
        freeUntil: new Date(Date.now() + 60_000).toISOString(),
      } };
    case 'handoff':
      return { ...status, workspace: {
        ...workspace, revision,
        currentSponsor: workspace.eligibleSponsors.find((sponsor) => sponsor.id === action.sponsorId) ?? workspace.currentSponsor,
        capCredits: action.capCredits, remainingCredits: action.capCredits,
      } };
  }
}

export function sandboxAdvance(status: CloudComputeStatus): CloudComputeStatus {
  const workspace = status.workspace;
  if (!workspace) return status;
  switch (workspace.phase) {
    case 'restoring':
      return { ...status, workspace: { ...workspace, phase: 'ready', billing: 'charging', canHandoff: true } };
    case 'save_drain':
      return { ...status, workspace: {
        ...workspace, phase: 'asleep', currentSponsor: null, canWake: true,
        capCredits: null, remainingCredits: null, freeUntil: null,
        receipt: { generation: 7, readySeconds: 0, charges: 0, viewerCharges: 0, free: [{ kind: 'save_drain', seconds: 4 }] },
      } };
    default:
      return status;
  }
}
