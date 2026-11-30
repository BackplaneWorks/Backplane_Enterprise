import React from 'react';
import { AppShell } from './components/AppShell';
import { Mark } from './components/ui';
import { SessionProvider, useSession } from './context/SessionContext';
import { canAccessTab } from './lib/rbac';
import { AdminView } from './views/AdminView';
import { CoDevView } from './views/CoDevView';
import { LibrarianView } from './views/LibrarianView';
import { InviteAcceptView } from './views/InviteAcceptView';
import { LoginView } from './views/LoginView';
import { OverviewView } from './views/OverviewView';
import { PurchasingView } from './views/PurchasingView';
import { SignupView } from './views/SignupView';
import { WorkspaceView } from './views/WorkspaceView';

/** Public pages addressed by path (everything else is the tabbed portal). */
export function publicPage(pathname: string): 'signup' | 'invite' | null {
  const p = pathname.replace(/\/+$/, '');
  if (p === '/signup') return 'signup';
  if (p === '/invite') return 'invite';
  return null;
}

const PortalRouter: React.FC = () => {
  const { principal, loading, activeTab, unreachable, retryBoot } = useSession();
  const page = typeof window === 'undefined' ? null : publicPage(window.location.pathname);

  // An invitation is accepted the same way whether or not a session exists.
  if (page === 'invite') {
    return <InviteAcceptView />;
  }

  if (loading) {
    return (
      <div className="boot" role="status">
        <div className="boot-inner">
          <Mark size={22} />
          <span>Checking session…</span>
        </div>
      </div>
    );
  }

  if (!principal && unreachable) {
    return (
      <div className="boot" role="alert">
        <div className="boot-inner stack">
          <Mark size={22} />
          <strong className="boot-title">The server is not answering</strong>
          <span>Your session is untouched. This page will work again when the control plane is back.</span>
          <button type="button" className="btn" onClick={retryBoot}>
            Try again
          </button>
        </div>
      </div>
    );
  }

  if (!principal) {
    return page === 'signup' ? <SignupView /> : <LoginView />;
  }

  const effectiveTab = canAccessTab(principal, activeTab) ? activeTab : 'overview';

  return (
    <AppShell>
      {effectiveTab === 'overview' && <OverviewView />}
      {effectiveTab === 'codev' && <CoDevView />}
      {effectiveTab === 'librarian' && <LibrarianView />}
      {effectiveTab === 'purchasing' && <PurchasingView />}
      {effectiveTab === 'workspace' && <WorkspaceView />}
      {effectiveTab === 'admin' && <AdminView />}
    </AppShell>
  );
};

export const App: React.FC = () => (
  <SessionProvider>
    <PortalRouter />
  </SessionProvider>
);

export default App;
