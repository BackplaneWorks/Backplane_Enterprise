import React, { useEffect, useId, useLayoutEffect, useRef } from 'react';

/**
 * Backplane's desktop primitives for the web, by the desktop kit's own names. What each says:
 * - `call`: solid accent, the one thing to press in a place. `fill-ok` / `fill-bad`: the same in another colour.
 * - `plain`: any other button. `quiet`: a button in a row of them. `danger`: plain with its words in red.
 * - `on`: in force. Never a call. Use `Choice`, `Segmented` or `open` rather than asking for it.
 * Styles: styles/kit.css. Examples: web/README.md.
 */
const cx = (...names: unknown[]) => names.filter((n) => typeof n === 'string' && n).join(' ');

export type KeyKind = 'plain' | 'call' | 'fill-ok' | 'fill-bad' | 'quiet' | 'danger';
export type KeySize = 'sm' | 'md' | 'lg';

interface KeyLook {
  kind?: KeyKind;
  size?: KeySize;
  /** As wide as what holds it. */
  block?: boolean;
  icon?: React.ReactNode;
}

const keyClass = ({ kind = 'plain', size = 'md', block }: KeyLook, on?: boolean, more?: string) =>
  cx('k-key', kind !== 'plain' && `k-${kind}`, size !== 'md' && `k-${size}`, block && 'k-block', on && 'k-on', more);

export interface ButtonProps extends KeyLook, React.ComponentProps<'button'> {
  /** Working on it: shows the squinner and cannot be pressed again. */
  busy?: boolean;
  /** It has a menu or card of its own; true while that is open. */
  open?: boolean;
}

export const Button: React.FC<ButtonProps> = ({
  kind, size, block, icon, busy, open, className, disabled, children, type = 'button', ...rest
}) => (
  <button
    type={type}
    className={keyClass({ kind, size, block }, open, className)}
    disabled={disabled || busy}
    aria-busy={busy || undefined}
    aria-expanded={open}
    {...rest}
  >
    {busy ? <Squinner size={12} /> : icon}
    {children}
  </button>
);

/** A link that looks like a button: for going somewhere, not for doing something. */
export const ButtonLink: React.FC<KeyLook & React.ComponentProps<'a'>> = ({
  kind, size, block, icon, className, children, ...rest
}) => (
  <a className={keyClass({ kind, size, block }, false, className)} {...rest}>
    {icon}
    {children}
  </a>
);

/** An icon alone. `label` is what a screen reader says and the tip shows. */
export const IconButton: React.FC<Omit<ButtonProps, 'children' | 'block' | 'icon'> & { label: string; icon: React.ReactNode }> = ({
  label, kind = 'quiet', className, ...rest
}) => <Button kind={kind} className={cx('k-icon', className)} aria-label={label} title={label} {...rest} />;

/** Something to choose on its own (a filter): chosen, or not. */
export const Choice: React.FC<Omit<ButtonProps, 'kind' | 'open' | 'onChange'> & { chosen: boolean; onChange: (chosen: boolean) => void }> = ({
  chosen, onChange, className, ...rest
}) => (
  <Button className={cx('k-choice', chosen && 'k-on', className)} aria-pressed={chosen} onClick={() => onChange(!chosen)} {...rest} />
);

export interface Option<T extends string> {
  value: T;
  label: React.ReactNode;
  disabled?: boolean;
}

/** One of a few, all in view: `segment`s in a `track`. */
export function Segmented<T extends string>({
  label, options, value, onChange, disabled,
}: {
  label: string;
  options: ReadonlyArray<Option<T>>;
  value: T;
  onChange: (value: T) => void;
  disabled?: boolean;
}) {
  return (
    <div className="k-track" role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          className={cx('k-key k-sm k-segment', o.value === value ? 'k-on' : 'k-quiet')}
          aria-pressed={o.value === value}
          disabled={disabled || o.disabled}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** On or off now. `children` are its words; without them give it an `aria-label`. */
export const Switch: React.FC<Omit<React.ComponentProps<'button'>, 'onChange'> & { on: boolean; onChange: (on: boolean) => void }> = ({
  on, onChange, className, children, ...rest
}) => (
  <button type="button" role="switch" aria-checked={on} className={cx('k-switch', className)} onClick={() => onChange(!on)} {...rest}>
    <span className="k-switch-body" aria-hidden="true" />
    {children}
  </button>
);

/** Picked, or not, for what comes next (a form, a list). `type="radio"` for one of several. */
export const Tick: React.FC<Omit<React.ComponentProps<'input'>, 'type'> & { type?: 'checkbox' | 'radio' }> = ({
  type = 'checkbox', className, children, ...rest
}) => (
  <label className={cx('k-tick', className)}>
    <input type={type} {...rest} />
    {children !== undefined && <span>{children}</span>}
  </label>
);

/** How far along a range, its name and value written over it. */
export const Slide: React.FC<{
  label: string;
  value: number;
  onChange: (value: number) => void;
  min?: number;
  max?: number;
  step?: number;
  /** The value in words, for eyes and screen readers ("$40"). */
  say?: (value: number) => string;
  disabled?: boolean;
}> = ({ label, value, onChange, min = 0, max = 100, step = 1, say = String, disabled }) => {
  const part = max > min ? Math.min(1, Math.max(0, (value - min) / (max - min))) : 0;
  return (
    <span className="k-slide">
      {/* The width is an SVG attribute: the page's CSP allows no style attribute. */}
      <svg className="k-slide-part" width={`${part * 100}%`} aria-hidden="true" />
      <span className="k-slide-words" aria-hidden="true">
        <span className="trunc">{label}</span>
        <span>{say(value)}</span>
      </span>
      <input
        type="range"
        aria-label={label}
        aria-valuetext={say(value)}
        {...{ min, max, step, value, disabled }}
        onChange={(e) => onChange(Number(e.target.value))}
      />
    </span>
  );
};

type Mono = { /** Identifiers, keys and code. */ mono?: boolean };

export const Input: React.FC<React.ComponentProps<'input'> & Mono> = ({ mono, className, ...rest }) => (
  <input className={cx('k-well', mono && 'k-mono', className)} {...rest} />
);

export const TextArea: React.FC<React.ComponentProps<'textarea'> & Mono> = ({ mono, className, ...rest }) => (
  <textarea className={cx('k-well', mono && 'k-mono', className)} {...rest} />
);

export const Select: React.FC<React.ComponentProps<'select'>> = ({ className, ...rest }) => (
  <span className={cx('k-select', className)}>
    <select className="k-well" {...rest} />
  </span>
);

interface ControlProps {
  id?: string;
  'aria-describedby'?: string;
  'aria-invalid'?: boolean;
}

/** One control with its label, a hint and what is wrong with it, tied together for screen readers. */
export const Field: React.FC<{
  label: React.ReactNode;
  hint?: React.ReactNode;
  error?: React.ReactNode;
  children: React.ReactElement<ControlProps>;
}> = ({ label, hint, error, children }) => {
  const made = useId();
  const id = children.props.id ?? made;
  const said = cx(children.props['aria-describedby'], hint ? `${id}-hint` : '', error ? `${id}-error` : '');
  return (
    <div className="k-field">
      <label className="k-field-label" htmlFor={id}>
        {label}
      </label>
      {React.cloneElement(children, {
        id,
        'aria-describedby': said || undefined,
        'aria-invalid': error ? true : children.props['aria-invalid'],
      })}
      {hint && <span className="k-field-hint" id={`${id}-hint`}>{hint}</span>}
      {error && <span className="k-field-error" id={`${id}-error`} role="alert">{error}</span>}
    </div>
  );
};

/** A row in a list that can be chosen. `side`: its count or state, at the right. */
export const Row: React.FC<React.ComponentProps<'button'> & { chosen?: boolean; side?: React.ReactNode }> = ({
  chosen, side, className, children, ...rest
}) => (
  <button type="button" className={cx('k-row', chosen && 'k-chosen', className)} aria-current={chosen || undefined} {...rest}>
    {children}
    {side !== undefined && <span className="k-row-side">{side}</span>}
  </button>
);

export interface TabItem<T extends string> {
  id: T;
  label: React.ReactNode;
  icon?: React.ReactNode;
}

/**
 * A panel's row of tabs. One Tab stop; arrows, Home and End move between them, Enter or Space opens one.
 * With `controls` a tab is `<controls>-tab-<id>` and names the panel `<controls>`.
 */
export function Tabs<T extends string>({
  label, tabs, value, onChange, controls,
}: {
  label: string;
  tabs: ReadonlyArray<TabItem<T>>;
  value: T;
  onChange: (id: T) => void;
  controls?: string;
}) {
  const strip = useRef<HTMLDivElement>(null);
  // On a phone the strip scrolls: never leave the tab on show off-screen. (jsdom has no scrollIntoView.)
  useEffect(() => {
    strip.current?.querySelector('[aria-selected="true"]')?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
  }, [value]);

  const move = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const all = [...e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
    const at = all.indexOf(document.activeElement as HTMLButtonElement);
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: all.length - 1 }[e.key];
    if (to === undefined || at < 0) return;
    e.preventDefault();
    all[(to + all.length) % all.length].focus();
  };

  return (
    <div className="k-strip" role="tablist" aria-label={label} ref={strip} onKeyDown={move}>
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          id={controls && `${controls}-tab-${t.id}`}
          className="k-tab"
          aria-selected={t.id === value}
          aria-controls={controls}
          tabIndex={t.id === value ? 0 : -1}
          onClick={() => onChange(t.id)}
        >
          {t.icon}
          {t.label}
        </button>
      ))}
    </div>
  );
}

/** The head of a section in a panel, and what is in it. */
export const Section: React.FC<{
  title: React.ReactNode;
  note?: React.ReactNode;
  actions?: React.ReactNode;
  children?: React.ReactNode;
}> = ({ title, note, actions, children }) => {
  const id = useId();
  return (
    <section aria-labelledby={id}>
      <header className="k-section-head">
        <h3 className="k-section-title" id={id}>{title}</h3>
        {(note !== undefined || actions) && (
          <div className="k-section-side">
            {note !== undefined && <span className="k-section-note">{note}</span>}
            {actions}
          </div>
        )}
      </header>
      {children}
    </section>
  );
};

/** What floats over the page until it is dealt with. Escape, its Close and a press outside all call `onClose`; `busy` holds it open. */
export const Sheet: React.FC<{
  open: boolean;
  title: React.ReactNode;
  onClose: () => void;
  actions?: React.ReactNode;
  busy?: boolean;
  children: React.ReactNode;
}> = ({ open, title, onClose, actions, busy, children }) => {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useLayoutEffect(() => {
    const d = ref.current;
    if (!open || !d) return;
    const opener = document.activeElement;
    // The browser's own modal: it holds focus inside. (jsdom has no showModal.)
    if (d.showModal) d.showModal();
    else d.setAttribute('open', '');
    // In a form, start at its first field rather than at Close.
    d.querySelector<HTMLElement>('.k-sheet-body :is(input, select, textarea):not(:disabled)')?.focus();
    return () => {
      d.close?.();
      // React may have taken the dialog off the page already, and then the browser does not give focus back.
      // Focus the caller has moved elsewhere stays there.
      const now = document.activeElement;
      const lost = !now || now === document.body || d.contains(now);
      if (lost && opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [open]);

  if (!open) return null;
  const close = () => {
    if (!busy) onClose();
  };
  return (
    <dialog
      ref={ref}
      className="k-sheet"
      aria-labelledby={id}
      onCancel={(e) => {
        // A file picker inside the sheet sends its own cancel up here: not ours.
        if (e.target !== e.currentTarget) return;
        e.preventDefault();
        close();
      }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <header className="k-sheet-head">
        <h2 className="k-sheet-title" id={id}>{title}</h2>
        <Button kind="quiet" size="sm" disabled={busy} onClick={close}>Close</Button>
      </header>
      <div className="k-sheet-body">{children}</div>
      {actions && <footer className="k-sheet-foot">{actions}</footer>}
    </dialog>
  );
};

/** Working on it. Decoration: say what is happening in words beside it. */
export const Squinner: React.FC<{ size?: number }> = ({ size = 16 }) => (
  <svg className="k-squinner" width={size} height={size} viewBox="0 0 30 30" aria-hidden="true" focusable="false">
    {/* Clockwise from the top left, then the middle: kit.css times them in this order. */}
    {[[0, 0], [11, 0], [22, 0], [22, 11], [22, 22], [11, 22], [0, 22], [0, 11], [11, 11]].map(([x, y]) => (
      <rect key={`${x}-${y}`} x={x} y={y} width="8" height="8" />
    ))}
  </svg>
);

const STATE_TITLE = {
  loading: 'Loading…',
  empty: 'Nothing here yet',
  error: 'This could not be loaded',
  denied: 'You do not have access to this',
} as const;

/** What a page or panel shows when it has nothing to show: still loading, empty, failed, or not allowed. */
export const PageState: React.FC<{
  state: keyof typeof STATE_TITLE;
  title?: string;
  children?: React.ReactNode;
  actions?: React.ReactNode;
  /** `error` only: adds "Try again". */
  onRetry?: () => void;
}> = ({ state, title = STATE_TITLE[state], children, actions, onRetry }) => {
  const retry = state === 'error' && onRetry;
  return (
    <div className="k-state" role={state === 'error' ? 'alert' : state === 'loading' ? 'status' : undefined}>
      {state === 'loading' && <Squinner size={20} />}
      <div className="k-state-title">{title}</div>
      {children && <div className="k-state-words">{children}</div>}
      {(actions || retry) && (
        <div className="k-state-actions">
          {retry && <Button onClick={onRetry}>Try again</Button>}
          {actions}
        </div>
      )}
    </div>
  );
};
