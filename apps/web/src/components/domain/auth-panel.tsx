import { useState } from 'react';
import type { FormEvent } from 'react';
import { Eye, EyeOff, LogIn, ShieldCheck, UserPlus } from 'lucide-react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { Spinner } from '@/components/ui/skeleton';
import { apiFetch, ApiError } from '@/lib/api';

/**
 * Combined sign-in and workspace creation panel. One email/password flow with a
 * single switch between existing-account access and account creation. Used by
 * the route gate and by individual pages when the API reports 401.
 */
export function AuthPanel({
  onAuthenticated,
  initialMode = 'login',
  showBackHome = false,
}: {
  onAuthenticated: () => void;
  initialMode?: 'login' | 'register';
  showBackHome?: boolean;
}) {
  const [mode, setMode] = useState<'login' | 'register'>(initialMode);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [error, setError] = useState<string | null>(null);
  const [fieldIssues, setFieldIssues] = useState<Array<{ path: string; message: string }>>([]);
  const [submitting, setSubmitting] = useState(false);

  const emailInvalid = touched.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
  const passwordInvalid = touched.password && (mode === 'register' ? password.length < 12 : password.length === 0);
  const nameInvalid = mode === 'register' && touched.displayName && displayName.trim().length === 0;
  const orgInvalid = mode === 'register' && touched.organizationName && organizationName.trim().length === 0;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setTouched({ email: true, password: true, displayName: true, organizationName: true });
    setError(null);
    setFieldIssues([]);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError('Enter a valid email address.');
      return;
    }
    if (mode === 'register' && password.length < 12) {
      setError('Use a password with at least 12 characters.');
      return;
    }
    if (mode === 'register' && (!displayName.trim() || !organizationName.trim())) {
      setError('Enter your name and an organization name to create a workspace.');
      return;
    }
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await apiFetch('/auth/login', { method: 'POST', body: JSON.stringify({ email: email.trim(), password }) });
      } else {
        await apiFetch('/auth/register', {
          method: 'POST',
          body: JSON.stringify({ email: email.trim(), password, displayName: displayName.trim(), organizationName: organizationName.trim() }),
        });
      }
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        const details = err.details as { issues?: Array<{ path: string; message: string }> } | undefined;
        if (details?.issues) setFieldIssues(details.issues);
      } else {
        setError('The request failed. Check that the API is running.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-md flex-col gap-4">
      <Card className="surface-gradient border-border-strong">
        <CardHeader className="gap-2">
          <span className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.18em] text-primary">
            <ShieldCheck className="size-3.5" aria-hidden="true" />
            SURFACE workspace access
          </span>
          <CardTitle className="text-2xl font-medium">{mode === 'login' ? 'Sign in to your workspace' : 'Create a workspace'}</CardTitle>
          <CardDescription className="text-[13px] leading-relaxed">
            {mode === 'login'
              ? 'Scans, findings and risk scores are scoped to your organization. Sign in to continue.'
              : 'Creates a user account, an organization workspace and an owner membership for that new workspace. No demo data is added.'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="flex flex-col gap-4" onSubmit={handleSubmit} noValidate>
            {mode === 'register' ? (
              <>
                <Field id="displayName" label="Your name" error={nameInvalid ? 'Enter your name.' : null}>
                  <Input
                    id="displayName"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    onBlur={() => setTouched((t) => ({ ...t, displayName: true }))}
                    autoComplete="name"
                    required
                    maxLength={120}
                    aria-invalid={nameInvalid || undefined}
                  />
                </Field>
                <Field id="organizationName" label="Organization name" error={orgInvalid ? 'Enter an organization name.' : null}>
                  <Input
                    id="organizationName"
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                    onBlur={() => setTouched((t) => ({ ...t, organizationName: true }))}
                    autoComplete="organization"
                    required
                    maxLength={120}
                    aria-invalid={orgInvalid || undefined}
                  />
                </Field>
              </>
            ) : null}
            <Field id="email" label="Email" error={emailInvalid ? 'Enter a valid email address.' : null}>
              <Input
                id="email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                onBlur={() => setTouched((t) => ({ ...t, email: true }))}
                autoComplete="email"
                required
                maxLength={320}
                aria-invalid={emailInvalid || undefined}
              />
            </Field>
            <Field
              id="password"
              label="Password"
              hint={mode === 'register' ? 'At least 12 characters.' : undefined}
              error={passwordInvalid ? (mode === 'register' ? 'Use at least 12 characters.' : 'Enter your password.') : null}
            >
              <div className="relative">
                <Input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onBlur={() => setTouched((t) => ({ ...t, password: true }))}
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  required
                  maxLength={200}
                  className="pr-10"
                  aria-invalid={passwordInvalid || undefined}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide characters' : 'Reveal characters'}
                  aria-pressed={showPassword}
                  title={showPassword ? 'Hide characters' : 'Show characters'}
                  className="absolute right-1 top-1/2 flex size-7 -translate-y-1/2 items-center justify-center rounded text-subtle transition-colors hover:bg-surface-3 hover:text-foreground"
                >
                  {showPassword ? <EyeOff className="size-4" aria-hidden="true" /> : <Eye className="size-4" aria-hidden="true" />}
                </button>
              </div>
            </Field>

            {error ? (
              <Alert variant="danger" title="Could not continue">
                {error}
                {fieldIssues.length > 0 ? (
                  <ul className="mt-1 list-disc pl-4">
                    {fieldIssues.map((issue) => (
                      <li key={`${issue.path}-${issue.message}`}>{issue.message}</li>
                    ))}
                  </ul>
                ) : null}
              </Alert>
            ) : null}

            <Button type="submit" disabled={submitting} className="mt-1">
              {submitting ? <Spinner className="text-primary-foreground" /> : mode === 'login' ? <LogIn aria-hidden="true" /> : <UserPlus aria-hidden="true" />}
              {mode === 'login' ? 'Sign in' : 'Create workspace'}
            </Button>
          </form>

          <div className="mt-4 border-t border-border pt-4">
            <p className="text-center text-xs text-muted-foreground">
              {mode === 'login' ? 'No account for this server yet?' : 'Already have an account?'}{' '}
              <button
                type="button"
                className="font-medium text-primary underline-offset-4 hover:underline"
                onClick={() => {
                  setMode(mode === 'login' ? 'register' : 'login');
                  setError(null);
                  setFieldIssues([]);
                  setTouched({});
                }}
              >
                {mode === 'login' ? 'Create a workspace' : 'Sign in'}
              </button>
            </p>
            <p className="mt-3 text-center text-[11px] leading-relaxed text-subtle">
              Email and password only. Social sign-in (Google, Apple) is not configured on this deployment. Password recovery is not available yet.
            </p>
          </div>
        </CardContent>
      </Card>
      <div className="flex items-center justify-center gap-4 text-xs text-muted-foreground">
        {showBackHome ? (
          <a href="#/" className="underline-offset-4 hover:text-foreground hover:underline">
            Back to home
          </a>
        ) : null}
        <a href="#/privacy" className="underline-offset-4 hover:text-foreground hover:underline">
          Privacy Policy
        </a>
        <a href="#/terms" className="underline-offset-4 hover:text-foreground hover:underline">
          Terms of Service
        </a>
      </div>
    </div>
  );
}

function Field({
  id,
  label,
  hint,
  error,
  children,
}: {
  id: string;
  label: string;
  hint?: string;
  error?: string | null;
  children: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-baseline justify-between gap-2">
        <Label htmlFor={id}>{label}</Label>
        {hint ? <span className="text-[11px] text-subtle">{hint}</span> : null}
      </div>
      {children}
      {error ? (
        <p role="alert" className="text-[11px] text-danger">
          {error}
        </p>
      ) : null}
    </div>
  );
}
