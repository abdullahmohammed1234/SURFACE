import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { AnimatePresence, motion, MotionConfig } from 'framer-motion';
import { Layers, ShieldCheck, Waypoints } from 'lucide-react';
import { AppShell } from '@/components/domain/app-shell';
import type { PageId } from '@/components/domain/app-shell';
import type { Tone } from '@/components/domain/status-indicator';
import { AuthPanel } from '@/components/domain/auth-panel';
import { Card } from '@/components/ui/card';
import { LoadingState } from '@/components/ui/skeleton';
import { LandingPage } from '@/pages/landing';
import { PrivacyPolicyPage, TermsOfServicePage } from '@/pages/legal';
import { apiFetch, ApiError } from '@/lib/api';
import type { MeResponse } from '@/lib/api-types';

const CommandCenterPage = lazy(() => import('@/pages/command-center').then((module) => ({ default: module.CommandCenterPage })));
const VulntracePage = lazy(() => import('@/pages/vulntrace').then((module) => ({ default: module.VulntracePage })));
const PrivilegePage = lazy(() => import('@/pages/privilege').then((module) => ({ default: module.PrivilegePage })));
const AttackmapPage = lazy(() => import('@/pages/attackmap').then((module) => ({ default: module.AttackmapPage })));
const GhostprintPage = lazy(() => import('@/pages/ghostprint').then((module) => ({ default: module.GhostprintPage })));
const ExposurePage = lazy(() => import('@/pages/exposure').then((module) => ({ default: module.ExposurePage })));
const IntelligenceGraphPage = lazy(() => import('@/pages/graph').then((module) => ({ default: module.IntelligenceGraphPage })));
const NarrativesPage = lazy(() => import('@/pages/narratives').then((module) => ({ default: module.NarrativesPage })));
const RemediationPage = lazy(() => import('@/pages/remediation').then((module) => ({ default: module.RemediationPage })));
const WhatIfPage = lazy(() => import('@/pages/whatif').then((module) => ({ default: module.WhatIfPage })));
const ReportsPage = lazy(() => import('@/pages/reports').then((module) => ({ default: module.ReportsPage })));

type Route =
  | { kind: 'landing' }
  | { kind: 'auth'; mode: 'login' | 'register' }
  | { kind: 'privacy' }
  | { kind: 'terms' }
  | { kind: 'app'; page: PageId; findingId: string | null };

function routeFromHash(): Route {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const [pathPart, queryPart] = raw.split('?');
  const path = (pathPart ?? '').replace(/\/+$/, '');
  const params = new URLSearchParams(queryPart ?? '');
  if (path === '' || path === 'home' || path === 'landing') return { kind: 'landing' };
  if (path === 'signin' || path === 'login' || path === 'register') {
    return { kind: 'auth', mode: path === 'register' || params.get('mode') === 'register' ? 'register' : 'login' };
  }
  if (path === 'privacy') return { kind: 'privacy' };
  if (path === 'terms') return { kind: 'terms' };
  const findingId = params.get('finding');
  // Legacy P0 route "#/findings" now resolves to the Exposure Center.
  if (path === 'findings' || path === 'exposure') return { kind: 'app', page: 'exposure', findingId };
  if (path === 'vulntrace') return { kind: 'app', page: 'vulntrace', findingId: null };
  if (path === 'privilege') return { kind: 'app', page: 'privilege', findingId: null };
  if (path === 'attackmap') return { kind: 'app', page: 'attackmap', findingId: null };
  if (path === 'ghostprint') return { kind: 'app', page: 'ghostprint', findingId: null };
  if (path === 'graph') return { kind: 'app', page: 'graph', findingId: null };
  if (path === 'narratives') return { kind: 'app', page: 'narratives', findingId: null };
  if (path === 'remediation') return { kind: 'app', page: 'remediation', findingId: null };
  if (path === 'whatif') return { kind: 'app', page: 'whatif', findingId: null };
  if (path === 'reports') return { kind: 'app', page: 'reports', findingId: null };
  return { kind: 'app', page: 'overview', findingId: null };
}

type SessionState = { phase: 'checking' } | { phase: 'guest' } | { phase: 'authed'; me: MeResponse };

export function App() {
  const [route, setRoute] = useState<Route>(routeFromHash);
  const [session, setSession] = useState<SessionState>({ phase: 'checking' });
  const [apiStatus, setApiStatus] = useState<{ label: string; tone: Tone }>({ label: 'Checking API…', tone: 'info' });

  useEffect(() => {
    const onHashChange = () => setRoute(routeFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    let cancelled = false;
    apiFetch<{ status: string }>('/health')
      .then((health) => {
        if (!cancelled) setApiStatus(health.status === 'ok' ? { label: 'API online', tone: 'success' } : { label: 'API degraded', tone: 'warning' });
      })
      .catch(() => {
        if (!cancelled) setApiStatus({ label: 'API offline', tone: 'danger' });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const checkSession = useCallback(async () => {
    try {
      const me = await apiFetch<MeResponse>('/auth/me');
      setSession({ phase: 'authed', me });
      setApiStatus({ label: 'API online', tone: 'success' });
      if (/^#\/(signin|login|register)/.test(window.location.hash)) {
        window.location.hash = '#/overview';
        setRoute({ kind: 'app', page: 'overview', findingId: null });
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setSession({ phase: 'guest' });
      } else {
        // Do not claim an authenticated session when the API cannot be checked.
        setSession({ phase: 'guest' });
        setApiStatus({ label: 'API unavailable', tone: 'danger' });
      }
    }
  }, []);

  useEffect(() => {
    // Check the existing session cookie once on load.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void checkSession();
  }, [checkSession]);

  const navigate = useCallback((next: PageId) => {
    window.location.hash = `#/${next}`;
    setRoute({ kind: 'app', page: next, findingId: null });
  }, []);

  const handleAuthenticated = useCallback(async () => {
    await checkSession();
    // An explicit sign-in route lands on the Command Center; a protected route
    // keeps its hash and renders as soon as the session is confirmed.
    const current = routeFromHash();
    if (current.kind === 'auth' || current.kind === 'landing') {
      window.location.hash = '#/overview';
      setRoute({ kind: 'app', page: 'overview', findingId: null });
    } else if (current.kind === 'app') {
      setRoute(current);
    }
  }, [checkSession]);

  const onSessionChange = useCallback((signedIn: boolean) => {
    setApiStatus((prev) => (signedIn && prev.tone !== 'success' ? { ...prev, tone: 'success' } : prev));
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      // The API requires application/json on state-changing requests; an empty
      // JSON body lets the CSRF guard pass so the server session is invalidated.
      await apiFetch('/auth/logout', { method: 'POST', body: '{}' });
    } catch {
      // The local state is cleared even if the network request fails.
    }
    setSession({ phase: 'guest' });
    window.location.hash = '#/';
    setRoute({ kind: 'landing' });
  }, []);

  if (route.kind === 'landing') return <LandingPage />;
  if (route.kind === 'privacy') return <PrivacyPolicyPage />;
  if (route.kind === 'terms') return <TermsOfServicePage />;

  if (route.kind === 'auth') {
    if (session.phase === 'authed') {
      return (
        <div className="flex min-h-screen items-center justify-center bg-background px-5">
          <Card className="w-full max-w-sm"><LoadingState label="Opening Command Center" rows={2} /></Card>
        </div>
      );
    }
    return (
      <div className="min-h-screen bg-background text-foreground">
        <header className="border-b border-border">
          <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-5">
            <a href="#/" className="flex items-center gap-2.5" aria-label="SURFACE home">
              <span className="flex size-8 items-center justify-center border border-primary/70 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
              <span className="font-mono text-sm font-semibold tracking-[0.22em]">SURFACE</span>
            </a>
            <span className="hidden font-mono text-[10px] uppercase tracking-[0.16em] text-subtle sm:inline">Unified Attack Surface Intelligence</span>
          </div>
        </header>
        <main className="mx-auto grid max-w-6xl gap-10 px-5 py-10 lg:grid-cols-[minmax(0,1fr)_420px] lg:items-center lg:gap-14 lg:py-16">
          <div className="flex flex-col gap-4">
            <p className="section-overline">Workspace access</p>
            <h1 className="max-w-xl text-balance font-display text-4xl font-medium leading-[1.08] sm:text-5xl">
              See your exposure. Understand your risk. Take control.
            </h1>
            <p className="max-w-lg text-[14px] leading-relaxed text-muted-foreground">
              Sign in to connect software, identity, infrastructure and digital exposure evidence in one organization-scoped workspace.
            </p>
            <ul className="mt-2 hidden max-w-lg flex-col border-t border-rule lg:flex">
              {[
                { Icon: Layers, title: 'Four engines, one standard of proof', copy: 'VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT feed a shared entity model and evidence store.' },
                { Icon: Waypoints, title: 'Cross-engine intelligence, only from stored links', copy: 'Narratives are deterministic and never created from proximity or guesswork.' },
                { Icon: ShieldCheck, title: 'Scoped to your organization', copy: 'Every query uses your session membership. Organization ids from the client are never trusted.' },
              ].map(({ Icon, title, copy }) => (
                <li key={title} className="flex items-start gap-3 border-b border-rule py-3.5">
                  <Icon className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                  <span>
                    <span className="block text-[13px] font-medium text-foreground">{title}</span>
                    <span className="mt-0.5 block text-[12px] leading-relaxed text-muted-foreground">{copy}</span>
                  </span>
                </li>
              ))}
            </ul>
            <p className="max-w-md text-[12px] leading-relaxed text-subtle">
              Registration creates a new organization workspace and makes you its owner. It never grants access to an existing organization.
            </p>
          </div>
          <AuthPanel key={route.mode} initialMode={route.mode} onAuthenticated={() => void handleAuthenticated()} showBackHome />
        </main>
      </div>
    );
  }

  // Protected application routes.
  const page = route.page;
  if (session.phase === 'checking') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background px-5">
        <Card className="w-full max-w-sm">
          <LoadingState label="Checking your session" rows={2} />
        </Card>
      </div>
    );
  }
  if (session.phase === 'guest') {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <header className="border-b border-border">
          <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-5">
            <a href="#/" className="flex items-center gap-2.5" aria-label="SURFACE home">
              <span className="flex size-8 items-center justify-center border border-primary/70 bg-primary/10 font-mono text-xs font-semibold text-primary">S</span>
              <span className="font-mono text-sm font-semibold tracking-[0.22em]">SURFACE</span>
            </a>
            <a href="#/" className="text-[13px] text-muted-foreground hover:text-foreground">Public home</a>
          </div>
        </header>
        <main className="mx-auto flex max-w-md flex-col gap-4 px-5 py-10 sm:py-16">
          <AuthPanel onAuthenticated={() => void handleAuthenticated()} showBackHome />
        </main>
      </div>
    );
  }

  const me = session.me;

  return (
    <MotionConfig reducedMotion="user">
      <AppShell
        page={page}
        onNavigate={navigate}
        apiStatus={apiStatus}
        user={{ displayName: me.user.displayName, email: me.user.email, organizationName: me.organization.name, role: me.role }}
        onSignOut={() => void handleSignOut()}
      >
        <Suspense
          fallback={
            <Card>
              <LoadingState label="Loading page" rows={4} />
            </Card>
          }
        >
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={page}
              initial={{ opacity: 0, y: 5 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            >
            {page === 'overview' ? <CommandCenterPage onNavigate={navigate} /> : null}
            {page === 'vulntrace' ? <VulntracePage onSessionChange={onSessionChange} onOpenExposure={() => navigate('exposure')} /> : null}
            {page === 'privilege' ? <PrivilegePage onSessionChange={onSessionChange} /> : null}
            {page === 'attackmap' ? <AttackmapPage onSessionChange={onSessionChange} /> : null}
            {page === 'ghostprint' ? <GhostprintPage onSessionChange={onSessionChange} /> : null}
            {page === 'exposure' ? (
              <ExposurePage
                onSessionChange={onSessionChange}
                onOpenVulntrace={() => navigate('vulntrace')}
                onOpenPrivilege={() => navigate('privilege')}
                onOpenAttackmap={() => navigate('attackmap')}
                onOpenGhostprint={() => navigate('ghostprint')}
                initialFindingId={route.findingId}
              />
            ) : null}
            {page === 'graph' ? <IntelligenceGraphPage /> : null}
            {page === 'narratives' ? <NarrativesPage onNavigate={navigate} /> : null}
            {page === 'remediation' ? <RemediationPage /> : null}
            {page === 'whatif' ? <WhatIfPage /> : null}
            {page === 'reports' ? <ReportsPage /> : null}
            </motion.div>
          </AnimatePresence>
        </Suspense>
      </AppShell>
    </MotionConfig>
  );
}
