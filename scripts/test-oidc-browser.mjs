import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { writeSync } from 'node:fs';
import { join } from 'node:path';
import { stdin } from 'node:process';

let input = '';
for await (const chunk of stdin) input += chunk;
const { project, origin, issuer, assurance, users, sessionFd, sessionUser } = JSON.parse(input);
const { chromium, webkit } = createRequire(join(project, 'apps/web/package.json'))('@playwright/test');
const demand = (condition, rule) => { if (!condition) throw new Error(rule); };

function otp(secret) {
  const moving = Buffer.alloc(8);
  moving.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac('sha1', secret).update(moving).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

for (const engine of sessionUser ? [chromium] : [chromium, webkit]) {
  let stage = 'browser startup';
  const browser = await engine.launch();

  async function signIn(page, fixture, linked, replacing = false) {
    const context = page.context();
    stage = 'app sign-in UI';
    if (!replacing) {
      await page.goto(origin);
      await page.getByRole('heading', { name: 'Sign in to Open Compliance' }).waitFor();
      await page.getByRole('textbox', { name: /Workspace ID/ }).fill('default');
      demand(await page.getByLabel('Access code').count() === 0, 'OIDC must omit preview code controls');
    }

    stage = 'authorization request';
    const authorize = page.waitForRequest(request => request.url().startsWith(`${issuer}/protocol/openid-connect/auth?`));
    if (replacing) {
      await page.evaluate(() => {
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = '/api/oidc/start';
        const workspace = document.createElement('input');
        workspace.type = 'hidden';
        workspace.name = 'workspaceId';
        workspace.value = 'default';
        form.append(workspace);
        document.body.append(form);
        form.requestSubmit();
      });
    } else {
      await page.getByRole('button', { name: 'Continue with SSO' }).click();
    }

    const auth = new URL((await authorize).url());
    demand(auth.searchParams.get('code_challenge_method') === 'S256', 'S256 must be negotiated');
    demand((auth.searchParams.get('code_challenge') || '').length === 43, 'valid PKCE challenge');
    demand(auth.searchParams.get('acr_values') === assurance, 'app requests required assurance');
    demand(auth.searchParams.get('redirect_uri') === `${origin}/api/oidc/callback`, 'exact redirect URI');

    stage = 'provider password step';
    await page.locator('#username').fill(fixture.username);
    await page.locator('#password').fill(fixture.password);
    await page.locator('#kc-login').click();
    stage = 'required provider OTP step';
    const codeField = page.locator('#otp');
    await codeField.waitFor();
    demand(page.url().startsWith(`${issuer}/login-actions/`), 'OTP must happen at the provider');
    if (!replacing) {
      demand((await context.request.get(`${origin}/api/checks`)).status() === 401,
        'password alone must not grant app access');
    }
    const callback = page.waitForResponse(response => new URL(response.url()).pathname === '/api/oidc/callback');
    await codeField.fill(otp(fixture.otp));
    await page.locator('#kc-login').click();
    const response = await callback;

    stage = 'app authorization decision';
    if (!linked) {
      demand(response.status() === 401, `unlinked callback HTTP ${response.status()}`);
      demand((await response.json()).error === 'identity_sign_in_failed', 'generic unlinked failure');
      demand((await context.request.get(`${origin}/api/checks`)).status() === 401, 'unlinked session absent');
      return;
    }

    demand(response.status() === 303, `linked callback HTTP ${response.status()}`);
    await page.getByRole('heading', { name: 'Overview', exact: true }).waitFor();
    const checks = await context.request.get(`${origin}/api/checks`);
    demand(checks.status() === 200, 'a linked identity receives an app session');
    const body = await checks.json();
    demand(body.access?.workspaceId === 'default' && body.checks.some(check => check.id === 'oidc-fixture'),
      'linked sees target workspace');
    const cookie = (await context.cookies(origin)).find(entry => entry.name === 'oc_loopback_session');
    demand(cookie?.httpOnly, 'linked sees a local HttpOnly session');
    return cookie;
  }

  try {
    for (const linked of sessionUser ? [true] : [false, true]) {
      const key = sessionUser ?? `${engine.name()}-${linked ? 'member' : 'unlinked'}`;
      const context = await browser.newContext({ viewport: { width: 768, height: 900 } });
      try {
        const page = await context.newPage();
        page.setDefaultTimeout(10000);
        const original = await signIn(page, users[key], linked);
        console.log(`${engine.name()}: S256 + password/TOTP + ${linked ? 'linked identity admitted' : 'unlinked identity denied'}`);
        if (linked && engine.name() === 'chromium') {
          let cookie = original;
          if (!sessionUser) {
            await context.clearCookies();
            await context.addCookies([original]);
            cookie = await signIn(page, users['replacement-member'], true, true);
            stage = 'session retirement after re-sign-in';
            demand(cookie.value !== original.value, 're-sign-in must issue a different app session');
            const probe = await browser.newContext();
            try {
              const previous = await probe.request.get(`${origin}/api/checks`, {
                headers: { Cookie: `${original.name}=${original.value}` },
              });
              demand(previous.status() === 401, 're-sign-in must retire the previous app session');
            } finally { await probe.close(); }
            console.log('chromium: re-sign-in retired the previous app session');
          }
          writeSync(sessionFd, `${cookie.name}=${cookie.value}`);
        }
      } finally { await context.close(); }
    }
  } catch (error) {
    const safe = error?.constructor === Error && /^(OIDC must omit|S256 must|valid PKCE|app requests|required provider|exact redirect|OTP must|password alone|linked callback|a linked|linked sees|unlinked callback|generic unlinked|unlinked session|re-sign-in must)/.test(error.message) ? `, ${error.message}` : '';
    console.error(`${engine.name()} validation failed during ${stage}${safe}`);
    process.exitCode = 1;
  } finally { await browser.close(); }
}
