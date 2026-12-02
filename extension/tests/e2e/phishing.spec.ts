import { expect, test } from './fixtures';
import { startTestServer, type TestServerHandle } from './server';

let server: TestServerHandle;

test.beforeAll(async () => {
  server = await startTestServer();
});

test.afterAll(async () => {
  await server.close();
});

test.beforeEach(() => {
  server.resetSubmittedCount();
});

test('allows benign documentation page without showing warning banner', async ({ page }) => {
  await page.goto(`${server.baseUrl}/benign`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);

  const bannerHost = page.locator('[data-testid="phishlens-warning-host"]');
  await expect(bannerHost).toHaveCount(0);
});

test('detects dynamic JS-cloaked phishing modal, blocks submit, and persists Trust override', async ({
  page,
  extensionId,
}) => {
  await page.goto(`${server.baseUrl}/cloaked-phish`, { waitUntil: 'domcontentloaded' });

  // Wait for the cloaked login modal to be injected via JS timer
  const cloakedModal = page.locator('#cloaked-login-modal');
  await expect(cloakedModal).toBeVisible({ timeout: 5000 });

  // Verify Shadow DOM warning banner appears in real time
  const bannerHost = page.locator('[data-testid="phishlens-warning-host"]');
  await expect(bannerHost).toBeVisible({ timeout: 10000 });

  const bannerCard = bannerHost.locator('[data-testid="phishlens-warning-banner"]');
  await expect(bannerCard).toBeVisible();
  await expect(bannerCard).toContainText(/Phishing|Suspicious/i);
  await expect(bannerCard).toContainText(/Form submission has been blocked by default/i);

  // Attempt to submit the cloaked form — extension must intercept & block submission
  await page.locator('#phish-submit').click();
  await page.waitForTimeout(400);
  expect(server.submittedCount()).toBe(0);
  expect(page.url()).toContain('/cloaked-phish');

  // Click "Trust this site" inside Shadow DOM banner
  await bannerHost.locator('[data-testid="phishlens-trust-site"]').click();
  await expect(bannerHost).toHaveCount(0);

  // Reload the page: trusted hostname in chrome.storage.local suppresses warning
  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect(page.locator('#cloaked-login-modal')).toBeVisible({ timeout: 5000 });
  await page.waitForTimeout(700);
  await expect(page.locator('[data-testid="phishlens-warning-host"]')).toHaveCount(0);

  // Verify popup UI displays the trusted site in local allowlist
  const popupPage = await page.context().newPage();
  await popupPage.goto(`chrome-extension://${extensionId}/src/ui/popup.html`, {
    waitUntil: 'domcontentloaded',
  });
  await expect(popupPage.locator('#allowlist-count')).toHaveText('1');
  await expect(popupPage.locator('#allowlist-items')).toContainText('127.0.0.1');

  // Verify direct URL scanner inside popup flags phishing URLs immediately
  await popupPage
    .locator('#url-scan-input')
    .fill('http://paypal-verify.secure-auth-check.xyz/login?sid=8842');
  await popupPage.locator('#url-scan-btn').click();
  await expect(popupPage.locator('#status-pill')).toHaveText('PHISHING', { timeout: 10000 });
  await expect(popupPage.locator('#host-value')).toHaveText('paypal-verify.secure-auth-check.xyz');
  await expect(popupPage.locator('#alert-box')).toBeVisible();
  await expect(popupPage.locator('#alert-box')).toContainText(/Fraud \/ Phishing/i);

  await popupPage.close();
});

test('automatically collects links on a page, flags fraud link, and shows alert on load and click', async ({
  page,
}) => {
  await page.goto(`${server.baseUrl}/page-with-bad-link`, { waitUntil: 'domcontentloaded' });

  const badLink = page.locator('#bad-link');
  await expect(badLink).toHaveAttribute('data-phishlens-status', 'phishing', { timeout: 10000 });

  const bannerHost = page.locator('[data-testid="phishlens-warning-host"]');
  await expect(bannerHost).toBeVisible({ timeout: 10000 });
  const bannerCard = bannerHost.locator('[data-testid="phishlens-warning-banner"]');
  await expect(bannerCard).toContainText(/Fraud \/ Phishing Link Detected on Page/i);

  // Clicking the flagged link must intercept navigation and show click-block alert
  await badLink.click();
  await expect(bannerCard).toContainText(/Navigation Blocked: Fraud \/ Phishing Link/i);
  expect(page.url()).toContain('/page-with-bad-link');
});
