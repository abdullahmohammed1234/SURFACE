import { expect, test } from '@playwright/test';
import type { Browser, Page } from '@playwright/test';

const ACCESS_BUNDLE = {
  reference_date: '2026-06-30',
  asset_name: 'Auth isolation access model',
  users: [{ id: 'u_1', name: 'Dana Admin', type: 'human', status: 'active' }],
  permissions: [{ id: 'p_wild', key: 'billing:*' }],
  roles: [{ id: 'r_admin', name: 'Wildcard Admin', permissions: ['p_wild'] }],
  assignments: [{ id: 'a_1', user: 'u_1', role: 'r_admin' }],
};

async function register(page: Page, email: string, org: string, name = 'Auth Analyst') {
  await page.goto('/#/signin?mode=register');
  await expect(page.getByRole('heading', { name: 'Create a workspace' })).toBeVisible();
  await page.getByLabel('Your name').fill(name);
  await page.getByLabel('Organization name').fill(org);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill('release hardening password');
  await page.getByRole('button', { name: 'Create workspace' }).click();
  await expect(page.getByRole('heading', { name: 'Command Center', exact: true })).toBeVisible({ timeout: 10_000 });
}

async function signOut(page: Page) {
  await page.locator('summary').click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'SURFACE', exact: true })).toBeVisible({ timeout: 10_000 });
}

test.describe('SURFACE authentication, route protection and organization isolation', () => {
  test('public pages are open, protected routes gate access and protected APIs reject guests', async ({ page, request }) => {
    test.setTimeout(90_000);

    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'SURFACE', exact: true })).toBeVisible();
    await expect(page.getByText('See your exposure. Understand your risk. Take control.').first()).toBeVisible();
    await page.goto('/#/privacy');
    await expect(page.getByRole('heading', { name: 'Privacy Policy' })).toBeVisible();
    await page.goto('/#/terms');
    await expect(page.getByRole('heading', { name: 'Terms of Service' })).toBeVisible();
    await page.goto('/#/signin');
    await expect(page.getByRole('heading', { name: 'Sign in to your workspace' })).toBeVisible();
    await page.goto('/#/signin?mode=register');
    await expect(page.getByRole('heading', { name: 'Create a workspace' })).toBeVisible();

    const protectedRoutes = ['overview', 'vulntrace', 'privilege', 'attackmap', 'ghostprint', 'exposure', 'graph', 'narratives', 'remediation', 'whatif', 'reports'];
    for (const route of protectedRoutes) {
      await page.goto(`/#/${route}`);
      await expect(page.getByRole('heading', { name: /Sign in to your workspace|Create a workspace/ })).toBeVisible({ timeout: 10_000 });
      expect(page.url()).toContain(`#/${route}`);
    }

    const protectedApis = [
      '/api/v1/command-center',
      '/api/v1/narratives',
      '/api/v1/remediation/queue',
      '/api/v1/reports/exposure?format=json',
      '/api/v1/findings',
      '/api/v1/assets',
      '/api/v1/auth/me',
    ];
    for (const api of protectedApis) {
      const res = await request.get(api);
      expect(res.status(), `${api} must reject guests`).toBe(401);
    }
  });

  test('registration validates input, persists the server session, rejects duplicates, signs out and signs back in', async ({ page }) => {
    test.setTimeout(90_000);
    const email = `auth.release.${Date.now()}@example.com`;
    const org = `Release Auth ${Date.now()}`;

    await page.goto('/#/signin?mode=register');
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByText('Enter a valid email address.').first()).toBeVisible();

    await page.getByLabel('Your name').fill('Release Analyst');
    await page.getByLabel('Organization name').fill(org);
    await page.getByLabel('Email').fill('not-an-email');
    await page.getByLabel('Password').fill('release hardening password');
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByText('Enter a valid email address.').first()).toBeVisible();

    await page.getByLabel('Email').fill(email);
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByRole('heading', { name: 'Command Center', exact: true })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(org).first()).toBeVisible();
    expect(page.url()).toContain('#/overview');

    // The server session survives a full page reload.
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Command Center', exact: true })).toBeVisible({ timeout: 10_000 });
    const me = await page.request.get('/api/v1/auth/me');
    expect(me.status()).toBe(200);
    expect((await me.json()).organization.name).toBe(org);

    // Sign-out invalidates the server session and returns to the public landing page.
    await signOut(page);
    const meAfterSignOut = await page.evaluate(async () => (await fetch('/api/v1/auth/me', { credentials: 'include' })).status);
    expect(meAfterSignOut).toBe(401);
    await page.reload();
    await expect(page.getByRole('heading', { name: 'SURFACE', exact: true })).toBeVisible();
    await page.goto('/#/overview');
    await expect(page.getByRole('heading', { name: 'Sign in to your workspace' })).toBeVisible({ timeout: 10_000 });

    // Wrong password gives one generic message; correct password signs in.
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Password').fill('wrong password is long enough');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByText('Invalid email or password.').first()).toBeVisible({ timeout: 10_000 });
    await page.getByLabel('Password').fill('release hardening password');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Command Center', exact: true })).toBeVisible({ timeout: 10_000 });

    // Duplicate registration is rejected safely and does not join the existing workspace.
    await signOut(page);
    await register(page, `dupe.owner.${Date.now()}@example.com`, `Duplicate Base ${Date.now()}`);
    await signOut(page);
    await page.goto('/#/signin?mode=register');
    await page.getByLabel('Your name').fill('Duplicate Attempt');
    await page.getByLabel('Organization name').fill('Duplicate Attempt Org');
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Password').fill('another long enough password');
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByText('An account with this email already exists.').first()).toBeVisible({ timeout: 10_000 });
  });

  test('two browser organizations stay isolated in the UI and by direct object ID', async ({ browser }: { browser: Browser }) => {
    test.setTimeout(90_000);
    const a = await browser.newContext();
    const b = await browser.newContext();
    try {
      const pageA = await a.newPage();
      const pageB = await b.newPage();
      await register(pageA, `iso.a.${Date.now()}@example.com`, `Isolation A ${Date.now()}`);
      await register(pageB, `iso.b.${Date.now()}@example.com`, `Isolation B ${Date.now()}`);

      const upload = await a.request.post('/api/v1/scans', {
        data: { engine: 'privilege', filename: 'isolation-a.json', content: JSON.stringify(ACCESS_BUNDLE) },
      });
      expect(upload.status()).toBe(202);
      const scanId = (await upload.json()).scan.id as string;
      await expect
        .poll(async () => {
          const res = await a.request.get(`/api/v1/scans/${scanId}`);
          return res.ok() ? (await res.json()).scan.status : 'missing';
        }, { timeout: 15_000 })
        .toBe('completed');

      const findingsA = (await (await a.request.get('/api/v1/findings')).json()).items as Array<{ id: string }>;
      expect(findingsA.length).toBeGreaterThan(0);

      // Organization B sees no A findings, queue items, Command Center feed or narrative details.
      expect((await (await b.request.get('/api/v1/findings')).json()).items).toEqual([]);
      expect((await (await b.request.get('/api/v1/remediation/queue')).json()).items).toEqual([]);
      expect((await (await b.request.get('/api/v1/command-center')).json()).priorityFeed).toEqual([]);
      expect((await (await b.request.get('/api/v1/narratives')).json()).items).toEqual([]);
      expect((await b.request.get(`/api/v1/findings/${findingsA[0]!.id}/remediation`)).status()).toBe(404);
      expect((await b.request.post(`/api/v1/findings/${findingsA[0]!.id}/remediation/notes`, { data: { note: 'cross-org' } })).status()).toBe(404);

      await pageA.goto('/#/overview');
      await pageA.reload();
      await expect(pageA.getByTestId('cc-metrics')).toBeVisible({ timeout: 10_000 });
      await expect(pageA.getByRole('button', { name: 'Open PRIVILEGE' })).toBeVisible();
      await pageB.goto('/#/overview');
      await expect(pageB.getByText('This workspace has no assessment data yet')).toBeVisible({ timeout: 10_000 });
    } finally {
      await a.close();
      await b.close();
    }
  });
});
