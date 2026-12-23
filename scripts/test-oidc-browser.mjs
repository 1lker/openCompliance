import { createHash, createHmac } from 'node:crypto';
import { createRequire } from 'node:module';
import { writeSync } from 'node:fs';
import { join } from 'node:path';
import { stdin } from 'node:process';

let input = '';
for await (const chunk of stdin) input += chunk;
const { project, origin, issuer, assurance, users, sessionFd, sessionUser } = JSON.parse(input);
const { chromium, webkit } = createRequire(join(project, 'apps/web/package.json'))('@playwright/test');
const demand = (condition, rule) => { if (!condition) throw new Error(rule); };
// Where a callback leads that opened no session.
const notFinished = '/?signIn=not_finished';
// Where a verified identity that belongs to no member leads.
const notAMember = '/?signIn=not_a_member';
const authorizationPath = `${issuer}/protocol/openid-connect/auth?`;

function otp(secret) {
  const moving = Buffer.alloc(8);
  moving.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = createHmac('sha1', secret).update(moving).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

for (const engine of sessionUser ? [chromium] : [chromium, webkit]) {
  let stage = 'browser startup';
  const browser = await engine.launch();

  async function signIn(page, fixture, accepted, { replacing = false, wrongVerifier = false } = {}) {
    const context = page.context();
    stage = 'app sign-in UI';
    if (!replacing) {
      await page.goto(origin);
      await page.getByRole('heading', { name: 'Sign in to Open Compliance' }).waitFor();
      demand(await page.getByLabel('Access code').count() === 0, 'OIDC must omit preview code controls');
    }

    stage = 'authorization request';
    let auth;
    if (wrongVerifier) {
      const start = await context.request.post(`${origin}/api/oidc/start`, {
        form: { workspaceId: 'default' },
        headers: { Origin: origin },
        maxRedirects: 0,
      });
      const location = start.headers().location;
      demand(start.status() === 303 && location?.startsWith(authorizationPath), 'fixture must receive a Keycloak redirect');
      auth = new URL(location);
      const differentChallenge = createHash('sha256').update('z'.repeat(43)).digest('base64url');
      demand(auth.searchParams.get('code_challenge') !== differentChallenge, 'fixture must use a different PKCE challenge');
      auth.searchParams.set('code_challenge', differentChallenge);
      await page.goto(auth.href);
    } else {
      const authorize = page.waitForRequest(request => request.url().startsWith(authorizationPath));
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
      auth = new URL((await authorize).url());
    }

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
      demand((await context.request.get(`${origin}/api/check-summaries`)).status() === 401,
        'password alone must not grant app access');
    }
    const flowCookie = (await context.cookies(origin)).find(entry => entry.name === 'oc_loopback_oidc_flow');
    const callback = page.waitForResponse(response => new URL(response.url()).pathname === '/api/oidc/callback');
    await codeField.fill(otp(fixture.otp));
    await page.locator('#kc-login').click();
    const response = await callback;

    if (wrongVerifier) {
      const callbackUrl = new URL(response.url());
      const cookies = (await response.request().headerValue('cookie'))?.split(/;\s*/);
      const state = auth.searchParams.get('state');
      demand(state && callbackUrl.searchParams.get('state') === state
        && callbackUrl.searchParams.get('code') && !callbackUrl.searchParams.has('error'),
        'fixture must receive a provider code for the original state');
      demand(flowCookie && cookies?.includes(`${flowCookie.name}=${flowCookie.value}`),
        'fixture must send the original flow cookie with the mismatched verifier');
    }

    stage = 'app authorization decision';
    if (!accepted) {
      demand(response.status() === 303, `denied callback HTTP ${response.status()}`);
      demand(response.headers().location === (wrongVerifier ? notFinished : notAMember), 'denied callback leads to the sign-in screen');
      demand((await context.request.get(`${origin}/api/check-summaries`)).status() === 401, 'denied session absent');
      return;
    }

    demand(response.status() === 303, `linked callback HTTP ${response.status()}`);
    if (!replacing && !sessionUser) {
      stage = 'replay of a used callback';
      demand(flowCookie, 'fixture must receive a flow cookie');
      const replayContext = await browser.newContext();
      try {
        await replayContext.addCookies([flowCookie]);
        const replay = await replayContext.request.get(response.url(), { maxRedirects: 0 });
        demand(replay.status() === 303 && replay.headers().location === notFinished, 'replayed callback must be refused');
        demand((await replayContext.request.get(`${origin}/api/check-summaries`)).status() === 401, 'replay session absent');
      } finally {
        await replayContext.close();
      }
      console.log(`${engine.name()}: replayed authorization callback refused`);
    }
    stage = 'app authorization decision';
    await page.getByRole('heading', { level: 1, name: 'Home', exact: true }).waitFor();
    const checks = await context.request.get(`${origin}/api/check-summaries`);
    demand(checks.status() === 200, 'a linked identity receives an app session');
    const body = await checks.json();
    demand(body.access?.workspaceId === 'default' && body.checks.some(check => check.id === 'oidc-fixture'),
      'linked sees target workspace');
    const cookie = (await context.cookies(origin)).find(entry => entry.name === 'oc_loopback_session');
    demand(cookie?.httpOnly, 'linked sees a local HttpOnly session');
    return cookie;
  }

  try {
    if (!sessionUser) {
      const wrongContext = await browser.newContext({ viewport: { width: 768, height: 900 } });
      try {
        const page = await wrongContext.newPage();
        page.setDefaultTimeout(10000);
        await signIn(page, users[`${engine.name()}-wrong-verifier-member`], false, { wrongVerifier: true });
        console.log(`${engine.name()}: linked identity with mismatched PKCE verifier denied`);
      } finally {
        await wrongContext.close();
      }
    }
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
            cookie = await signIn(page, users['replacement-member'], true, { replacing: true });
            stage = 'session retirement after re-sign-in';
            demand(cookie.value !== original.value, 're-sign-in must issue a different app session');
            const probe = await browser.newContext();
            try {
              const previous = await probe.request.get(`${origin}/api/check-summaries`, {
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
    const safe = error?.constructor === Error && /^(OIDC must omit|S256 must|valid PKCE|app requests|required provider|exact redirect|OTP must|password alone|linked callback|a linked|linked sees|denied callback|generic denied|denied session|fixture must|replayed callback|generic replay|replay session|re-sign-in must)/.test(error.message) ? `, ${error.message}` : '';
    console.error(`${engine.name()} validation failed during ${stage}${safe}`);
    process.exitCode = 1;
  } finally { await browser.close(); }
}
