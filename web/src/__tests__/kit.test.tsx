import fs from 'node:fs';
import path from 'node:path';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AccentPicker, ThemeSwitch } from '../components/ui';
import {
  Button, Choice, Field, IconButton, Input, PageState, Row, Section, Segmented, Sheet, Slide, Switch, Tabs, Tick,
} from '../components/kit';

describe('kit', () => {
  it('the theme and accent pickers set one device preference and mark what is in force', () => {
    render(<><ThemeSwitch /><AccentPicker /></>);
    const html = document.documentElement;
    fireEvent.change(screen.getByRole('combobox', { name: 'Theme' }), { target: { value: 'cockpit' } });
    fireEvent.click(screen.getByRole('button', { name: 'Blue' }));
    expect(html.dataset).toMatchObject({ theme: 'cockpit', accent: 'blue' });
    expect(screen.getByRole('button', { name: 'Blue' })).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(screen.getByRole('button', { name: "Theme's own" }));
    expect(html.dataset.accent).toBeUndefined();
    fireEvent.change(screen.getByRole('combobox', { name: 'Theme' }), { target: { value: 'system' } });
  });

  it('a busy button says so and cannot be pressed twice; a plain one never submits a form', () => {
    const press = vi.fn();
    const { rerender } = render(<Button kind="call" onClick={press}>Save</Button>);
    const button = screen.getByRole('button', { name: 'Save' });
    expect(button).toHaveAttribute('type', 'button');
    expect(button).not.toHaveAttribute('aria-expanded');
    fireEvent.click(button);
    rerender(<Button kind="call" busy onClick={press}>Save</Button>);
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('aria-busy', 'true');
    fireEvent.click(button);
    expect(press).toHaveBeenCalledTimes(1);
  });

  it('a button with a menu reports whether it is open', () => {
    render(<Button open={false}>More</Button>);
    expect(screen.getByRole('button', { name: 'More' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('switch, choice, tick and segments report their state and the next value', () => {
    const on = vi.fn();
    const chosen = vi.fn();
    const picked = vi.fn();
    const mode = vi.fn();
    render(
      <>
        <Switch on onChange={on}>Always on</Switch>
        <Choice chosen={false} onChange={chosen}>Mine</Choice>
        <Tick checked={false} onChange={(e) => picked(e.target.checked)}>Engineer</Tick>
        <Segmented label="Layers" value="show" onChange={mode} options={[{ value: 'show', label: 'Show' }, { value: 'dim', label: 'Dim' }]} />
        <IconButton label="Refresh" icon={<svg />} />
      </>,
    );
    const sw = screen.getByRole('switch', { name: 'Always on' });
    expect(sw).toHaveAttribute('aria-checked', 'true');
    fireEvent.click(sw);
    expect(on).toHaveBeenCalledWith(false);
    fireEvent.click(screen.getByRole('button', { name: 'Mine', pressed: false }));
    expect(chosen).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Engineer' }));
    expect(picked).toHaveBeenCalledWith(true);
    expect(screen.getByRole('button', { name: 'Show' })).toHaveAttribute('aria-pressed', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Dim' }));
    expect(mode).toHaveBeenCalledWith('dim');
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
  });

  it('a field ties its label, hint and error to its control', () => {
    render(<Field label="Name" hint="Shown to everyone" error="Taken"><Input /></Field>);
    const input = screen.getByLabelText('Name');
    expect(input).toHaveAccessibleDescription('Shown to everyone Taken');
    expect(input).toBeInvalid();
  });

  it('a slide fills as far as its value without a style attribute', () => {
    const change = vi.fn();
    const { container } = render(<Slide label="Budget" value={50} min={0} max={200} say={(v) => `$${v}`} onChange={change} />);
    const range = screen.getByRole('slider', { name: 'Budget' });
    expect(range).toHaveAttribute('aria-valuetext', '$50');
    expect(container.querySelector('.k-slide-part')).toHaveAttribute('width', '25%');
    expect(container.querySelector('[style]')).toBeNull();
    fireEvent.change(range, { target: { value: '80' } });
    expect(change).toHaveBeenCalledWith(80);
  });

  it('tabs are one Tab stop, and arrows move focus without opening', () => {
    const open = vi.fn();
    render(<Tabs label="Parts" value="b" onChange={open} controls="p" tabs={[{ id: 'a', label: 'A' }, { id: 'b', label: 'B' }, { id: 'c', label: 'C' }]} />);
    const [a, b, c] = screen.getAllByRole('tab');
    expect([a, b, c].map((t) => t.tabIndex)).toEqual([-1, 0, -1]);
    expect(b).toHaveAttribute('aria-controls', 'p');
    b.focus();
    fireEvent.keyDown(b, { key: 'ArrowRight' });
    expect(c).toHaveFocus();
    fireEvent.keyDown(c, { key: 'ArrowRight' });
    expect(a).toHaveFocus();
    fireEvent.keyDown(a, { key: 'End' });
    expect(c).toHaveFocus();
    expect(open).not.toHaveBeenCalled();
    fireEvent.click(c);
    expect(open).toHaveBeenCalledWith('c');
  });

  it('a sheet closes by Escape, by Close and by a press outside, and not while busy', () => {
    const closed = vi.fn();
    const Host = ({ busy }: { busy?: boolean }) => (
      <Sheet open title="Add a seat" busy={busy} onClose={closed}><Input aria-label="Email" /></Sheet>
    );
    const { rerender } = render(<Host />);
    const sheet = screen.getByRole('dialog', { name: 'Add a seat' });
    fireEvent(sheet, new Event('cancel', { cancelable: true }));
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    fireEvent.mouseDown(sheet);
    expect(closed).toHaveBeenCalledTimes(3);
    fireEvent.mouseDown(screen.getByLabelText('Email'));
    expect(closed).toHaveBeenCalledTimes(3);
    rerender(<Host busy />);
    fireEvent(sheet, new Event('cancel', { cancelable: true }));
    fireEvent.mouseDown(sheet);
    expect(closed).toHaveBeenCalledTimes(3);
  });

  it('a sheet starts at its first field and gives focus back to what opened it, however it goes away', () => {
    const Host = ({ open, mounted = true }: { open: boolean; mounted?: boolean }) => (
      <>
        <Button>Add a seat</Button>
        <Button>Elsewhere</Button>
        {mounted && <Sheet open={open} title="Seat" onClose={() => undefined}><Input aria-label="Email" /></Sheet>}
      </>
    );
    const { rerender } = render(<Host open={false} />);
    const opener = screen.getByRole('button', { name: 'Add a seat' });
    const show = () => {
      opener.focus();
      rerender(<Host open />);
      expect(screen.getByLabelText('Email')).toHaveFocus();
    };
    show();
    rerender(<Host open={false} />);
    expect(opener).toHaveFocus();
    show();
    rerender(<Host open mounted={false} />);
    expect(opener).toHaveFocus();
    // focus the caller moved on purpose is left alone
    rerender(<Host open={false} />);
    show();
    screen.getByRole('button', { name: 'Elsewhere' }).focus();
    rerender(<Host open={false} />);
    expect(screen.getByRole('button', { name: 'Elsewhere' })).toHaveFocus();
  });

  it('rows, sections and page states name themselves', () => {
    const retry = vi.fn();
    render(
      <>
        <Section title="Seats" note="3 of 5"><Row chosen>Ada</Row></Section>
        <PageState state="loading" title="Loading seats…" />
        <PageState state="error" onRetry={retry}>The server did not answer.</PageState>
        <PageState state="denied" />
      </>,
    );
    expect(screen.getByRole('region', { name: 'Seats' })).toContainElement(screen.getByRole('button', { name: 'Ada' }));
    expect(screen.getByRole('button', { name: 'Ada' })).toHaveAttribute('aria-current', 'true');
    expect(screen.getByRole('status')).toHaveTextContent('Loading seats…');
    expect(screen.getByRole('alert')).toHaveTextContent('The server did not answer.');
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(retry).toHaveBeenCalled();
    expect(screen.getByText('You do not have access to this')).toBeInTheDocument();
  });

  it('a quiet button is lifted while what it opens is open', () => {
    render(<Button kind="quiet" open>More</Button>);
    expect(screen.getByRole('button', { name: 'More' })).toHaveClass('k-quiet', 'k-on');
    // .k-quiet stands after .k-on and would win: every rule of its own leaves .k-on alone
    const css = fs.readFileSync(path.resolve(__dirname, '../styles/kit.css'), 'utf8');
    expect(css).not.toMatch(/^\.k-quiet(?!:not\(\.k-on\))/m);
  });

  it('kit.css takes every colour from the theme and every variable it uses is defined', () => {
    const styles = path.resolve(__dirname, '../styles');
    const read = (f: string) => fs.readFileSync(path.join(styles, f), 'utf8');
    const css = read('kit.css').replace(/\/\*[\s\S]*?\*\//g, '');
    expect(css).not.toMatch(/#[0-9a-f]{3,8}\b|\b(rgb|hsl)a?\(/i);
    const defined = new Set(
      fs.readdirSync(styles).filter((f) => f.endsWith('.css')).flatMap((f) => [...read(f).matchAll(/(--[a-z0-9-]+)\s*:/g)].map((m) => m[1])),
    );
    const missing = [...new Set([...css.matchAll(/var\((--[a-z0-9-]+)/g)].map((m) => m[1]))].filter((v) => !defined.has(v));
    expect(missing).toEqual([]);
  });
});
