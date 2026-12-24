import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";

const path = "/api/email-settings";

export type EmailSource = "environment" | "app" | "none";

export type EmailRelay = {
  host: string;
  port: number;
  security: "tls" | "starttls" | "none";
  from: string;
  username: string | null;
  hasPassword: boolean;
  passwordOpens: boolean;
};

export type EmailSettings = {
  source: EmailSource;
  canChange: boolean;
  canSaveSecrets: boolean;
  relay: EmailRelay | null;
};

export type EmailRelayInput = {
  host: string;
  port: number;
  from: string;
  username?: string;
  password?: string;
};

export type SenderRecord = { record: "spf" | "dmarc" | "dkim"; outcome: "passed" | "failed" | "insufficient_evidence" };

export type EmailTestResult = {
  sent: boolean;
  failure: string | null;
  recipient: string | null;
  domain: string;
  records: SenderRecord[];
};

export const emailSettingsKey = (access: WorkspaceAccess) => ["email-settings", ...sessionScopeKey(access)] as const;

const isString = (value: unknown): value is string => typeof value === "string";
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null;

function relay(value: unknown): EmailRelay | null {
  if (value === null) return null;
  if (!isRecord(value)) throw new Error("Invalid email relay");
  const { host, port, security, from, username, hasPassword, passwordOpens } = value;
  if (!isString(host) || typeof port !== "number" || (security !== "tls" && security !== "starttls" && security !== "none")
    || !isString(from) || (username !== null && !isString(username))
    || typeof hasPassword !== "boolean" || typeof passwordOpens !== "boolean") {
    throw new Error("Invalid email relay");
  }
  return { host, port, security, from, username, hasPassword, passwordOpens };
}

function settings(payload: Record<string, unknown>): EmailSettings {
  const { source, canChange, canSaveSecrets } = payload;
  if ((source !== "environment" && source !== "app" && source !== "none")
    || typeof canChange !== "boolean" || typeof canSaveSecrets !== "boolean") {
    throw new Error("Invalid email settings");
  }
  return { source, canChange, canSaveSecrets, relay: relay(payload.relay ?? null) };
}

const RECORDS = new Set(["spf", "dmarc", "dkim"]);
const OUTCOMES = new Set(["passed", "failed", "insufficient_evidence"]);

function testResult(payload: Record<string, unknown>): EmailTestResult {
  const { sent, failure, recipient, domain, records } = payload;
  if (typeof sent !== "boolean" || (failure !== null && !isString(failure))
    || (recipient !== null && !isString(recipient)) || !isString(domain) || !Array.isArray(records)) {
    throw new Error("Invalid email test result");
  }
  return {
    sent, failure, recipient, domain,
    records: records.filter((entry): entry is SenderRecord => isRecord(entry)
      && RECORDS.has(String(entry.record)) && OUTCOMES.has(String(entry.outcome))),
  };
}

export async function readEmailSettings(access: WorkspaceAccess, signal: AbortSignal) {
  return settings(await requestControlPayload(path, access, { signal: withRequestTimeout(signal) }));
}

export async function saveEmailSettings(access: WorkspaceAccess, input: EmailRelayInput) {
  return settings(await requestControlPayload(path, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: withRequestTimeout(),
  }));
}

export async function removeEmailSettings(access: WorkspaceAccess) {
  return settings(await requestControlPayload(path, access, { method: "DELETE", signal: withRequestTimeout() }));
}

// The relay and the DNS reads each have their own bound on the server; leave time for its answer.
const TEST_TIMEOUT_MS = 30_000;

export async function testEmailSettings(access: WorkspaceAccess, input: EmailRelayInput) {
  return testResult(await requestControlPayload(`${path}/test`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: withRequestTimeout(undefined, TEST_TIMEOUT_MS),
  }));
}

/** How a provider fills the form. The server keeps no provider list: a preset only fills fields. */
export type EmailProvider = {
  value: string;
  label: string;
  /** A fixed SMTP host; absent when the administrator types it (region or other). */
  host?: string;
  /** The host to start from when the administrator may change it. */
  hostHint?: string;
  /** The port to start from. */
  port: number;
  /** The ports the provider documents, for the form to offer. */
  ports: readonly number[];
  /** A fixed user name, which the form then does not ask for. */
  username?: string;
  /** Which word the password field uses. */
  secret: "apiKey" | "smtpPassword" | "appPassword" | "password";
};

export const emailProviders: readonly EmailProvider[] = [
  { value: "resend", label: "Resend", host: "smtp.resend.com", port: 465, ports: [465, 587], username: "resend", secret: "apiKey" },
  { value: "ses", label: "Amazon SES", hostHint: "email-smtp.eu-west-1.amazonaws.com", port: 587, ports: [587, 465], secret: "smtpPassword" },
  { value: "postmark", label: "Postmark", host: "smtp.postmarkapp.com", port: 587, ports: [587, 2525], secret: "smtpPassword" },
  { value: "sendgrid", label: "SendGrid", host: "smtp.sendgrid.net", port: 587, ports: [587, 465, 2525], username: "apikey", secret: "apiKey" },
  { value: "mailgun", label: "Mailgun", hostHint: "smtp.mailgun.org", port: 587, ports: [587, 465, 2525], secret: "smtpPassword" },
  { value: "brevo", label: "Brevo", host: "smtp-relay.brevo.com", port: 587, ports: [587, 465, 2525], secret: "smtpPassword" },
  { value: "google", label: "Google Workspace", host: "smtp.gmail.com", port: 587, ports: [587, 465], secret: "appPassword" },
  { value: "microsoft", label: "Microsoft 365", host: "smtp.office365.com", port: 587, ports: [587], secret: "password" },
];

/** The provider a saved relay belongs to, by its host; any other host is the administrator's own relay. */
export function emailProviderOf(relay: EmailRelay | null): string | undefined {
  if (!relay) return undefined;
  const host = relay.host.toLowerCase();
  return emailProviders.find((provider) => provider.host === host)?.value
    ?? (host.startsWith("email-smtp.") && host.endsWith(".amazonaws.com") ? "ses" : undefined)
    ?? (host === "smtp.mailgun.org" || host === "smtp.eu.mailgun.org" ? "mailgun" : undefined)
    ?? "other";
}
