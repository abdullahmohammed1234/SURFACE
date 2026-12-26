import { expect, test } from '@playwright/test';

/**
 * Smoke tests. They run against the built web app (vite preview) and the API
 * with an in-memory database and a local mock of the OSV API.
 */
test.describe('SURFACE smoke', () => {
  test('public landing page renders first for unauthenticated visitors', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'SURFACE', exact: true })).toBeVisible();
    await expect(page.getByText('See your exposure. Understand your risk. Take control.').first()).toBeVisible();
    await expect(page.getByRole('link', { name: 'Get Started' }).first()).toHaveAttribute('href', '#/signin?mode=register');
    await expect(page.getByRole('link', { name: 'Explore the Platform' })).toHaveAttribute('href', '#demo');
    for (const engine of ['VULNTRACE', 'PRIVILEGE', 'ATTACKMAP', 'GHOSTPRINT']) {
      await expect(page.getByText(engine).first()).toBeVisible();
    }
    await expect(page.getByText('Fictional sample data').first()).toBeVisible();
    // Protected pages are not exposed without a session.
    await page.goto('/#/overview');
    await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
    await page.goto('/#/privacy');
    await expect(page.getByRole('heading', { name: 'Privacy Policy' })).toBeVisible();
    await page.goto('/#/terms');
    await expect(page.getByRole('heading', { name: 'Terms of Service' })).toBeVisible();
  });

  test('design system page renders components with simulated data labelled after sign-in', async ({ page }) => {
    await page.goto('/#/design');
    await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: 'Create a workspace' }).click();
    await page.getByLabel('Your name').fill('Playwright Designer');
    await page.getByLabel('Organization name').fill('E2E Design Workspace');
    await page.getByLabel('Email').fill(`e2e.design.${Date.now()}@example.com`);
    await page.getByLabel('Password').fill('e2e password is long enough');
    await page.getByRole('button', { name: 'Create workspace' }).click();
    await expect(page.getByText('Component showcase')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('Simulated graph')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Severity indicators' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Open dialog' })).toBeVisible();
    await page.getByRole('button', { name: 'Open dialog' }).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await expect(page.getByText('Rebuild exposure chains')).toBeVisible();
  });

  test('exposure center asks for sign-in, registers a workspace and shows an honest empty state', async ({ page }) => {
    await page.goto('/#/exposure');
    await expect(page.getByText('Sign in to your workspace')).toBeVisible({ timeout: 10_000 });

    await page.getByRole('button', { name: 'Create a workspace' }).click();
    await page.getByLabel('Your name').fill('Playwright Analyst');
    await page.getByLabel('Organization name').fill('E2E Empty Workspace');
    await page.getByLabel('Email').fill(`e2e.empty.${Date.now()}@example.com`);
    await page.getByLabel('Password').fill('e2e password is long enough');
    await page.getByRole('button', { name: 'Create workspace' }).click();

    await expect(page.getByText('E2E Empty Workspace').first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('No exposure data yet')).toBeVisible();
  });
});
