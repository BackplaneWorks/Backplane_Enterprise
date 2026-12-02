import { describe, expect, it } from 'vitest';
import { activityLabel, actorLabel } from '../lib/format';

describe('activity wording', () => {
  it('never shows the internal words for a Cloud Hub', () => {
    const actions = [
      'boat_vm.created',
      'boat.enrollment_token_minted',
      'vm.woken',
      'vault.secret_granted_to_vm',
      'vault.secret_revoked_from_vm',
      'push.vm_credential_issued',
    ];
    for (const action of actions) {
      expect(activityLabel(action)).not.toMatch(/boat|\bvm\b/i);
    }
    expect(activityLabel('boat_vm.created')).toBe('Cloud Hub created');
    expect(activityLabel('vault.secret_revoked_from_vm')).toBe('Vault secret taken back from a Cloud Hub');
  });

  it("names the server's own parts by what they do, and leaves people as they are", () => {
    expect(actorLabel('boat-relay')).toBe('Cloud Hub relay');
    expect(actorLabel('ec2-provisioner')).toBe('Cloud Hub launcher');
    expect(actorLabel('vm')).toBe('Cloud Hub');
    expect(actorLabel('maya.chen@aeroworks.example')).toBe('maya.chen@aeroworks.example');
    expect(actorLabel(null)).toBe('system');
  });
});
