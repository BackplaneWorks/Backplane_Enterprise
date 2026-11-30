import React, { useState } from 'react';
import { api } from '../../api/endpoints';
import { Empty, Panel, Status } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import { usd } from '../../lib/format';
import type { LlmPolicy, LlmProviderPolicy } from '../../types/domain';

// The ids are the API's (`LlmProvider`, snake_case); the labels are for people.
export const LLM_PROVIDER_LABEL: Record<string, string> = {
  anthropic: 'Anthropic',
  openai: 'OpenAI',
  google: 'Google',
  aws_bedrock: 'AWS Bedrock',
  azure_openai: 'Azure OpenAI',
  self_hosted: 'Self-hosted',
};

// These reach an endpoint the organization names; self-hosted cannot work without one.
const TAKES_BASE_URL = new Set(['self_hosted', 'azure_openai']);

const providerLabel = (id: string) => LLM_PROVIDER_LABEL[id] ?? id;

/**
 * Admin → LLM Policy: which providers and models agents may use, whether a zero-data-retention
 * contract is required, the monthly budget, and whether external MCP servers need approval.
 * Every change sends the whole policy; the server validates it and its answer is what is shown.
 */
export const LlmPolicySection: React.FC = () => {
  const { sandboxMode, llmPolicy, setLlmPolicy, notify, recordAudit } = useSession();
  const [busy, setBusy] = useState(false);
  const [newModel, setNewModel] = useState('');
  const [newProvider, setNewProvider] = useState('anthropic');
  const [newBaseUrl, setNewBaseUrl] = useState('');
  const [editingBudget, setEditingBudget] = useState(false);
  const [budget, setBudget] = useState('');

  const save = async (next: LlmPolicy, audit: string, detail: string, done?: string): Promise<boolean> => {
    setBusy(true);
    try {
      const saved = sandboxMode ? next : await api.updateLlmPolicy(next);
      setLlmPolicy(saved);
      recordAudit(audit, detail);
      if (done) notify('success', done);
      return true;
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'The policy was not changed');
      return false;
    } finally {
      setBusy(false);
    }
  };

  const withProvider = (id: string, change: (p: LlmProviderPolicy) => LlmProviderPolicy): LlmPolicy => ({
    ...llmPolicy,
    providers: llmPolicy.providers.map((p) => (p.provider === id ? change(p) : p)),
  });

  const zdrProviders = llmPolicy.providers.filter((p) => p.zdr).length;

  const toggleZdrRequired = () => {
    const next = !llmPolicy.zdrRequired;
    if (next && zdrProviders === 0) {
      notify('error', 'Mark at least one provider as ZDR first: with none, no model could be used.');
      return;
    }
    void save(
      { ...llmPolicy, zdrRequired: next },
      'admin.llm_policy.zdr_toggled',
      `zdrRequired=${String(next)}`,
      next ? 'ZDR-only routing is on: only providers marked ZDR are used.' : 'ZDR-only routing is off.',
    );
  };

  const toggleProviderZdr = (p: LlmProviderPolicy) => {
    if (p.zdr && llmPolicy.zdrRequired && zdrProviders === 1) {
      notify('error', 'This is the only ZDR provider while ZDR-only is on. Turn ZDR-only off first.');
      return;
    }
    void save(withProvider(p.provider, (x) => ({ ...x, zdr: !x.zdr })), 'admin.llm_policy.provider_zdr', `${p.provider}=${String(!p.zdr)}`);
  };

  const removeModel = (p: LlmProviderPolicy, model: string) => {
    // A provider with no models allows nothing: removing its last one removes the provider.
    const next: LlmPolicy = {
      ...llmPolicy,
      providers: llmPolicy.providers
        .map((x) => (x.provider === p.provider ? { ...x, models: x.models.filter((m) => m !== model) } : x))
        .filter((x) => x.models.length > 0),
    };
    if (next.zdrRequired && !next.providers.some((x) => x.zdr)) {
      notify('error', 'That would leave no ZDR provider while ZDR-only is on.');
      return;
    }
    void save(next, 'admin.llm_policy.model_removed', `${p.provider}:${model}`);
  };

  const addModel = async (e: React.FormEvent) => {
    e.preventDefault();
    const model = newModel.trim();
    if (!model) return;
    const body = model.endsWith('*') ? model.slice(0, -1) : model;
    if (body.includes('*')) {
      notify('error', 'A model is an exact id, or a prefix ending in * (for example claude-*).');
      return;
    }
    const existing = llmPolicy.providers.find((p) => p.provider === newProvider);
    const baseUrl = newBaseUrl.trim();
    if (!existing && newProvider === 'self_hosted' && !baseUrl) {
      notify('error', 'A self-hosted provider needs its https base URL.');
      return;
    }
    if (baseUrl && !/^https:\/\/[^/\s]+/i.test(baseUrl)) {
      notify('error', 'The base URL must be an https:// URL.');
      return;
    }
    const next: LlmPolicy = existing
      ? withProvider(newProvider, (p) => ({ ...p, models: Array.from(new Set([...p.models, model])) }))
      : {
          ...llmPolicy,
          providers: [
            ...llmPolicy.providers,
            { provider: newProvider, models: [model], zdr: false, ...(baseUrl ? { baseUrl } : {}) },
          ],
        };
    if (await save(next, 'admin.llm_policy.model_added', `${newProvider}:${model}`)) {
      setNewModel('');
      setNewBaseUrl('');
    }
  };

  const saveBudget = async (e: React.FormEvent) => {
    e.preventDefault();
    const amount = budget.trim() === '' ? null : Number(budget);
    if (amount !== null && (!Number.isFinite(amount) || amount < 0)) {
      notify('error', 'The budget is a positive amount in USD, or empty for no cap.');
      return;
    }
    const cents = amount === null ? null : Math.round(amount * 100);
    if (await save({ ...llmPolicy, monthlyBudgetCents: cents }, 'admin.llm_policy.budget', cents === null ? 'no cap' : String(cents))) {
      setEditingBudget(false);
    }
  };

  const needsBaseUrl = TAKES_BASE_URL.has(newProvider) && !llmPolicy.providers.some((p) => p.provider === newProvider);

  return (
    <>
      <Panel
        title="Routing policy"
        actions={
          <button
            type="button"
            role="switch"
            aria-checked={llmPolicy.zdrRequired}
            className="switch"
            disabled={busy}
            onClick={toggleZdrRequired}
          >
            {llmPolicy.zdrRequired ? 'ZDR-Only Enforced: ON' : 'ZDR-Only Enforced: OFF'}
          </button>
        }
      >
        <div className="panel-note">
          With ZDR-only on, agents may route only to providers you have marked as under a
          zero-data-retention contract. Turn it on if your organization&apos;s own provider agreement
          requires it.
        </div>
        <dl className="kv flush wide">
          <dt>Zero data retention</dt>
          <dd className={llmPolicy.zdrRequired ? 'c-ok' : undefined}>
            {llmPolicy.zdrRequired ? 'required for every request' : 'not required'}
            <span className="dim">
              {' '}
              · {zdrProviders} of {llmPolicy.providers.length} providers marked ZDR
            </span>
          </dd>
          <dt>External MCP servers</dt>
          <dd className="between">
            <span>{llmPolicy.allowExternalMcp ? 'allowed without approval' : 'need a second person’s approval'}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={busy}
              onClick={() =>
                void save(
                  { ...llmPolicy, allowExternalMcp: !llmPolicy.allowExternalMcp },
                  'admin.llm_policy.external_mcp',
                  String(!llmPolicy.allowExternalMcp),
                )
              }
            >
              {llmPolicy.allowExternalMcp ? 'Require approval' : 'Allow without approval'}
            </button>
          </dd>
          <dt>Monthly budget</dt>
          <dd>
            {editingBudget ? (
              <form className="row tight" onSubmit={(e) => void saveBudget(e)}>
                <input
                  className="input mono w-amount"
                  aria-label="Monthly budget in USD"
                  inputMode="decimal"
                  placeholder="no cap"
                  autoFocus
                  value={budget}
                  onChange={(e) => setBudget(e.target.value)}
                />
                <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                  Save budget
                </button>
                <button type="button" className="btn btn-sm" onClick={() => setEditingBudget(false)}>
                  Cancel
                </button>
              </form>
            ) : (
              <span className="between">
                <span>
                  {llmPolicy.monthlyBudgetCents !== null ? usd(llmPolicy.monthlyBudgetCents / 100) : 'no cap'}
                  <span className="dim"> · spend past it waits for approval</span>
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => {
                    setBudget(llmPolicy.monthlyBudgetCents !== null ? (llmPolicy.monthlyBudgetCents / 100).toString() : '');
                    setEditingBudget(true);
                  }}
                >
                  Edit budget
                </button>
              </span>
            )}
          </dd>
        </dl>
      </Panel>

      <Panel title="Provider allowlist" meta={llmPolicy.providers.length || undefined}>
        {llmPolicy.providers.length === 0 ? (
          <Empty title="No providers allowed" variant="compact">
            Add a model below to start an allowlist. Until then agents cannot call any LLM.
          </Empty>
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Allowed models</th>
                  <th className="r">Retention</th>
                </tr>
              </thead>
              <tbody>
                {llmPolicy.providers.map((prov) => {
                  const blocked = llmPolicy.zdrRequired && !prov.zdr;
                  return (
                    <tr key={prov.provider} className={blocked ? 'off' : ''}>
                      <td className="shrink">
                        <div className="cell-main">{providerLabel(prov.provider)}</div>
                        {prov.baseUrl && <div className="cell-sub break">{prov.baseUrl}</div>}
                      </td>
                      <td>
                        <div className="row tight">
                          {prov.models.map((mod) => (
                            <span key={mod} className="tag tag-x">
                              {mod === '*' ? 'any model' : mod}
                              <button
                                type="button"
                                aria-label={`Remove ${mod} from ${providerLabel(prov.provider)}`}
                                disabled={busy}
                                onClick={() => removeModel(prov, mod)}
                              >
                                ×
                              </button>
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="r shrink">
                        <span className="row tight nowrap end">
                          {blocked ? (
                            <Status tone="bad">blocked by ZDR-only</Status>
                          ) : (
                            <Status tone={prov.zdr ? 'ok' : 'idle'}>{prov.zdr ? 'ZDR contract' : 'standard'}</Status>
                          )}
                          <button
                            type="button"
                            role="switch"
                            aria-checked={prov.zdr}
                            aria-label={`${providerLabel(prov.provider)} has a ZDR contract`}
                            className="switch sm"
                            disabled={busy}
                            onClick={() => toggleProviderZdr(prov)}
                          >
                            ZDR
                          </button>
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <form className="panel-foot attach" onSubmit={(e) => void addModel(e)}>
          <select
            className="select fit"
            aria-label="Provider"
            value={newProvider}
            onChange={(e) => setNewProvider(e.target.value)}
          >
            {Object.entries(LLM_PROVIDER_LABEL).map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
          <input
            className="input mono"
            aria-label="Model ID"
            placeholder="Add allowed model ID (e.g. claude-haiku-4, or claude-*)"
            value={newModel}
            onChange={(e) => setNewModel(e.target.value)}
          />
          {needsBaseUrl && (
            <input
              className="input mono"
              aria-label="Provider base URL"
              type="url"
              placeholder={newProvider === 'self_hosted' ? 'https://llm.internal.example/v1 (required)' : 'https://<resource>.openai.azure.com'}
              value={newBaseUrl}
              onChange={(e) => setNewBaseUrl(e.target.value)}
            />
          )}
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !newModel.trim()}>
            Allow Model
          </button>
        </form>
      </Panel>
    </>
  );
};
