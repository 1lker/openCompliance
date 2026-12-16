import { i18n } from "../i18n";
import { translate } from "../i18n/securityOperations";
import type { SetupProbe } from "./transport";

// A probe code can cover several failures. Only replace a known diagnostic in full
// so a new server hint, or extra detail from a newer version, remains visible.
export function localizedProbeHint(probe: SetupProbe, text: string, isExampleWorkspace: boolean): string | undefined {
  if (!text || !/^[a-z0-9_]+$/.test(probe.code)) return undefined;

  if (probe.code === "not_enabled") {
    const match = /^The (.+) connector is not enabled\.$/.exec(text);
    if (match) return translate("probeHints.not_enabled", { provider: match[1] });
  }
  if (probe.code === "shared_sign_in_required") {
    const match = /^Configure shared OIDC sign-in before enabling the (.+) connector\.$/.exec(text);
    if (match) return translate("probeHints.shared_sign_in_required", { provider: match[1] });
  }
  if (probe.code === "workspace_invalid") {
    const match = /^Set (OPEN_COMPLIANCE_\w+_WORKSPACE) to the (private )?workspace that owns the (.+) (connector|connection)\.$/.exec(text);
    if (match && (match[2] || match[4] === "connector")) {
      const key = match[4] === "connection" ? "probeHints.privateConnection"
        : match[2] ? "probeHints.privateWorkspace" : "probeHints.workspace";
      return translate(key, { setting: match[1], provider: match[3] });
    }
  }
  if (probe.code === "public_demo") {
    const match = /^The public demo cannot (read|hold) (.+)\. Remove the (OPEN_COMPLIANCE_\w+_\*) settings or turn the public demo off\.$/.exec(text);
    if (match?.[1] === "read") {
      return translate("probeHints.demoRead", { provider: match[2], settings: match[3] });
    }
    if (match?.[2]?.endsWith(" credentials")) {
      return translate("probeHints.demoCredentials", { provider: match[2].slice(0, -" credentials".length), settings: match[3] });
    }
  }
  if (probe.code === "test_setting_invalid") {
    const match = /^One of the (OPEN_COMPLIANCE_\w+_\*) test settings holds a value the test cannot use\. The offline check and the startup log name it\.$/.exec(text);
    if (match) return translate("probeHints.test_setting_invalid", { settings: match[1] });
  }
  if (probe.code.endsWith("_unreadable")) {
    const token = /^The (.+) API token file cannot be read or holds no usable token\. Check (OPEN_COMPLIANCE_\w+_FILE) names a readable, non-empty file on the server\.$/.exec(text);
    if (token) return translate("probeHints.token", { provider: token[1], setting: token[2] });
    const secret = /^The (.+) client secret file cannot be read or holds no usable secret\. Check (OPEN_COMPLIANCE_\w+_FILE) names a readable, non-empty file on the server\.$/.exec(text);
    if (secret) return translate("probeHints.secret", { provider: secret[1], setting: secret[2] });
  }

  const code = probe.code === "tls_unavailable" ? "endpoint_unreachable" : probe.code;
  const specific = `probeHints.${probe.id}_${code}`;
  const keys = [specific, `probeHints.${code}`];
  if (probe.id === "google_cloud" && (code === "credential_unreadable" || code === "credential_refused")) {
    keys.unshift(`${specific}_host`);
  }
  // Match the wording previously displayed for Google Cloud before translating the entire hint.
  const displayed = code === "shared_sign_in_required" ? text.replace("shared OIDC sign-in", translate("setup.sharedSignIn", { lng: "en" })) : text;
  for (const key of keys) {
    if (i18n.getResource("en", "security-operations", key) === displayed) {
      return translate(isExampleWorkspace && code === "preview_sign_in" ? "probeHints.examplePreview" : key);
    }
  }
  return undefined;
}
