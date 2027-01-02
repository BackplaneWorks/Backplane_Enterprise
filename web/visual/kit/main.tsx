// Every kit control in every state, for pictures (visual/kit.mjs). ?theme=cockpit|dark|light&accent=blue
import React, { useState } from 'react';
import ReactDOM from 'react-dom/client';
import {
  Button, ButtonLink, Choice, Field, IconButton, Input, PageState, Row, Section, Segmented,
  Select, Sheet, Slide, Squinner, Switch, Tabs, TextArea, Tick,
} from '../../src/components/kit';
import { AccentPicker, Icon } from '../../src/components/ui';
import '../../src/styles/tokens.css';
import '../../src/styles/layout.css';
import '../../src/styles/components.css';
import '../../src/styles/kit.css';
import './kit.css';

const query = new URLSearchParams(window.location.search);
const theme = query.get('theme') ?? 'cockpit';
document.documentElement.dataset.theme = theme;
document.documentElement.classList.toggle('light', theme === 'light');
const accent = query.get('accent');
if (accent) document.documentElement.dataset.accent = accent;

const LAYERS = ['show', 'dim', 'hide'].map((value) => ({ value, label: value[0].toUpperCase() + value.slice(1) }));
const TABS = [
  { id: 'layers', label: 'Layers', icon: <Icon name="board" size={13} /> },
  { id: 'projects', label: 'Projects', icon: <Icon name="library" size={13} /> },
  { id: 'people', label: 'People' },
];

const Kit = () => {
  const [tab, setTab] = useState('layers');
  const [layer, setLayer] = useState('show');
  const [row, setRow] = useState('F.Cu');
  const [on, setOn] = useState(true);
  const [limit, setLimit] = useState(200);
  const [sheet, setSheet] = useState(query.has('sheet'));
  return (
    <main className="kit-page">
      <div className="kit-panel">
        <Tabs label="Panel" tabs={TABS} value={tab} onChange={setTab} controls="panel" />
        <div role="tabpanel" id="panel" aria-labelledby={`panel-tab-${tab}`}>
          <div className="kit-line">
            <span>Inactive layers</span>
            <Segmented label="Inactive layers" options={LAYERS} value={layer} onChange={setLayer} />
          </div>
          <Section title="Copper" note="3">
            {['F.Cu', 'In1.Cu', 'B.Cu'].map((n) => (
              <Row key={n} side="shown" chosen={n === row} onClick={() => setRow(n)}>{n}</Row>
            ))}
          </Section>
          <Section title="Buttons">
            <div className="kit-line">
              <Button icon={<Icon name="orders" size={14} />} kind="call">Order</Button>
              <Button>Run checks</Button>
              <Button open>Open</Button>
              <Button kind="quiet">Quiet</Button>
              <Button kind="danger">Remove</Button>
              <IconButton label="Library" icon={<Icon name="library" size={14} />} />
            </div>
            <div className="kit-line">
              <Button kind="fill-ok">Approve</Button>
              <Button kind="fill-bad">Yes, remove it</Button>
              <Button kind="call" busy>Saving</Button>
              <Button disabled>Disabled</Button>
              <Button kind="call" disabled>Disabled</Button>
            </div>
            <div className="kit-line">
              <Button size="sm">Small</Button>
              <Button size="lg">Large</Button>
              <ButtonLink href="#link">Link</ButtonLink>
              <Choice chosen onChange={() => undefined}>Chosen</Choice>
              <Choice chosen={false} onChange={() => undefined}>Not chosen</Choice>
            </div>
          </Section>
        </div>
      </div>
      <div className="kit-panel">
        <Section title="Fields">
          <div className="kit-stack">
            <Field label="Name" hint="Shown to everyone"><Input defaultValue="Carrier board" /></Field>
            <Field label="Key" error="That key is taken"><Input mono defaultValue="CB-01" /></Field>
            <Field label="Role"><Select defaultValue="e"><option value="e">Engineer</option></Select></Field>
            <Field label="Notes"><TextArea rows={2} placeholder="Anything to add" /></Field>
            <Field label="Locked"><Input disabled defaultValue="Set by your organization" /></Field>
          </div>
        </Section>
        <Section title="Choices">
          <div className="kit-line">
            <Switch on={on} onChange={setOn}>Always on</Switch>
            <Switch on={false} onChange={() => undefined}>Off</Switch>
            <Switch on disabled onChange={() => undefined}>Locked</Switch>
          </div>
          <div className="kit-line">
            <Tick defaultChecked>Picked</Tick>
            <Tick>Not picked</Tick>
            <Tick type="radio" name="r" defaultChecked>One</Tick>
            <Tick type="radio" name="r">Other</Tick>
          </div>
          <div className="kit-stack">
            <Slide label="Monthly limit" value={limit} max={500} say={(v) => `$${v}`} onChange={setLimit} />
          </div>
        </Section>
      </div>
      <div className="kit-panel">
        <Section title="Accent"><div className="kit-line"><AccentPicker /></div></Section>
        <Section title="Page states" note={<Squinner size={12} />}>
          <PageState state="loading" title="Loading seats…" />
          <PageState state="empty" title="No seats yet" actions={<Button kind="call" onClick={() => setSheet(true)}>Add a seat</Button>} />
          <PageState state="error" onRetry={() => undefined}>The server did not answer.</PageState>
          <PageState state="denied">Ask an admin for the Members permission.</PageState>
        </Section>
      </div>
      <Sheet open={sheet} title="Add a seat" onClose={() => setSheet(false)} actions={<Button kind="call">Add</Button>}>
        <Field label="Email"><Input type="email" placeholder="name@example.com" /></Field>
      </Sheet>
    </main>
  );
};

ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><Kit /></React.StrictMode>);
