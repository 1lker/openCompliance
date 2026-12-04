import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { bounded } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { views } from "../workspace-nav";
import { loadEmailDomains, type EmailDomains } from "./transport";

function healthOf(state: EmailDomains): ConnectionHealthState {
  if (state.domains.length === 0) return "not_configured";
  if (!state.lastRun) return "configured";
  return state.lastRun.complete ? "verified" : "degraded";
}

function countText(state: EmailDomains): string {
  const results = state.domains.flatMap((domain) => domain.results);
  const failed = results.filter((result) => result.outcome === "failed").length;
  const insufficient = results.filter((result) => result.outcome === "insufficient_evidence").length;
  const domains = state.domains.length === 1 ? "1 domain" : `${state.domains.length} domains`;
  if (results.length === 0) return `${domains}, not checked yet`;
  return `${domains}, ${failed} failed, ${insufficient} insufficient evidence`;
}

/** The email domains connection on Connectors: its health, what the last run found, and the way to its screen. */
export default function EmailDomainsCard({ access }: { access: WorkspaceAccess }) {
  const [state, setState] = useState<EmailDomains>();

  useEffect(() => {
    const controller = new AbortController();
    loadEmailDomains(access, bounded(controller.signal)).then(
      (loaded) => { if (!controller.signal.aborted) setState(loaded); },
      () => undefined,
    );
    return () => controller.abort();
  }, [access]);

  if (!state) return null;
  return (
    <Region title="Email domains"
      description="SPF, DKIM and DMARC records read from public DNS. No credentials are needed."
      actions={<Button label="Open email domains" variant="secondary" href={views["email-domains"].href} />}>
      <Panel>
        <VStack gap={1}>
          <ConnectorHealthText state={healthOf(state)} />
          <Text>{state.domains.length === 0 ? "No domain is listed yet." : countText(state)}</Text>
          {state.lastRun && (
            <Text type="supporting" color="secondary">Last run: <DateText value={state.lastRun.finishedAt} withTime /></Text>
          )}
        </VStack>
      </Panel>
    </Region>
  );
}
