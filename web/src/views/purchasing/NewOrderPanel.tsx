import React, { useState } from 'react';
import { api } from '../../api/endpoints';
import { Panel } from '../../components/ui';
import { useSession } from '../../context/SessionContext';
import type { OrderRecord } from '../../types/domain';

interface NewOrderPanelProps {
  /** Prefill from the BOM on screen. */
  boardName: string;
  quantity: number;
  bomTotalUsd: number;
  onDone: () => void;
}

/** Draft a fab order. It is sealed with the tenant key and starts in `draft`: nothing is placed. */
export const NewOrderPanel: React.FC<NewOrderPanelProps> = ({ boardName, quantity, bomTotalUsd, onDone }) => {
  const { principal, sandboxMode, setOrders, notify, recordAudit } = useSession();
  const [title, setTitle] = useState(boardName ? `${boardName} × ${quantity}` : '');
  const [board, setBoard] = useState(boardName);
  const [qty, setQty] = useState(quantity);
  const [total, setTotal] = useState(bomTotalUsd > 0 ? bomTotalUsd.toFixed(2) : '');
  const [vendor, setVendor] = useState('');
  const [fabRef, setFabRef] = useState('');
  const [customerEmail, setCustomerEmail] = useState('');
  const [notes, setNotes] = useState('');
  const [paymentRequired, setPaymentRequired] = useState(false);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const amount = total.trim() === '' ? 0 : Number(total);
    if (!title.trim()) return;
    if (!Number.isFinite(amount) || amount < 0) {
      notify('error', 'Total must be a positive amount, or left empty until the quote arrives.');
      return;
    }
    const payload = {
      title: title.trim(),
      boardName: board.trim(),
      quantity: Math.max(1, Math.round(qty)),
      currency: 'USD',
      totalCents: Math.round(amount * 100),
      vendorName: vendor.trim(),
      fabReference: fabRef.trim(),
      quoteNotes: notes.trim(),
      paymentRequired,
      ...(customerEmail.trim() ? { customerEmail: customerEmail.trim() } : {}),
    };
    setBusy(true);
    try {
      const created: OrderRecord = sandboxMode
        ? {
            id: `ord-${Date.now().toString(36)}`,
            orderNumber: `BP-${Date.now().toString(36).toUpperCase()}`,
            boardName: payload.boardName,
            quantity: payload.quantity,
            totalCents: payload.totalCents,
            state: 'draft',
            fabReference: payload.fabReference,
            envelopeKeyVersion: 1,
            aadBinding: '',
            approvalRequired: true,
            updatedAt: new Date().toISOString(),
          }
        : await api.createOrder(payload);
      setOrders((prev) => [created, ...prev]);
      recordAudit('order.created', created.orderNumber);
      notify('success', `${created.orderNumber} drafted. Send it for approval when the quote is in.`);
      onDone();
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Could not create the order');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel title="New order" meta={`drafted by ${principal?.email ?? 'you'} · sealed with the tenant key`}>
      <form className="panel-body stack" onSubmit={(e) => void handleSubmit(e)}>
        <div className="form-grid three">
          <label className="field span-2">
            <span className="field-cap">Title *</span>
            <input
              className="input"
              required
              autoFocus
              maxLength={200}
              placeholder="Motor controller rev C × 25"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Board</span>
            <input className="input" maxLength={200} value={board} onChange={(e) => setBoard(e.target.value)} />
          </label>
          <label className="field">
            <span className="field-cap">Quantity</span>
            <input
              className="input mono"
              type="number"
              min={1}
              value={qty}
              onChange={(e) => setQty(Number(e.target.value) || 1)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Total (USD)</span>
            <input
              className="input mono"
              inputMode="decimal"
              placeholder="from the quote"
              value={total}
              onChange={(e) => setTotal(e.target.value)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Payment</span>
            <select
              className="select"
              aria-label="Payment"
              value={paymentRequired ? 'card' : 'invoice'}
              onChange={(e) => setPaymentRequired(e.target.value === 'card')}
            >
              <option value="invoice">On the fab&apos;s invoice</option>
              <option value="card">Card, through Stripe Checkout</option>
            </select>
          </label>
          <label className="field">
            <span className="field-cap">Fab / vendor</span>
            <input className="input" maxLength={200} value={vendor} onChange={(e) => setVendor(e.target.value)} />
          </label>
          <label className="field">
            <span className="field-cap">Fab reference</span>
            <input
              className="input mono"
              maxLength={200}
              placeholder="quote or PO number"
              value={fabRef}
              onChange={(e) => setFabRef(e.target.value)}
            />
          </label>
          <label className="field">
            <span className="field-cap">Customer e-mail</span>
            <input
              className="input mono"
              type="email"
              placeholder="for status updates"
              value={customerEmail}
              onChange={(e) => setCustomerEmail(e.target.value)}
            />
          </label>
        </div>
        <label className="field">
          <span className="field-cap">Quote notes</span>
          <textarea className="textarea" rows={2} maxLength={2000} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </label>
        <div className="row">
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !title.trim()}>
            Draft order
          </button>
          <button type="button" className="btn btn-sm" onClick={onDone}>
            Cancel
          </button>
          <span className="field-hint">A draft places nothing. Placing an order needs an approver.</span>
        </div>
      </form>
    </Panel>
  );
};
