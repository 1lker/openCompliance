import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { riskRegisterKeys } from "./queries";
import RiskSnapshot from "./RiskSnapshot";
import { listRiskRevisions, type Risk } from "./transport";

export default function RiskHistory({ current, access, onAccessError }: {
  current: Risk; access: WorkspaceAccess; onAccessError: (failure: unknown) => void;
}) {
  const read = useCallback(async (before: string | null, signal: AbortSignal) => {
    const { revisions, nextBefore } = await listRiskRevisions(access, current, before, signal);
    return { items: revisions.map((risk) => ({ id: String(risk.revision), risk })), nextBefore };
  }, [access, current]);
  const history = usePagedRecordsQuery(riskRegisterKeys.revisions(access, current.id), read, onAccessError);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  const cursor = history.page?.nextBefore ?? null;

  return (
    <VStack as="section" id="risk-history" aria-labelledby="risk-history-heading" gap={3}>
      <Heading id="risk-history-heading" level={2} ref={heading} tabIndex={-1}>Risk history</Heading>
      {history.page?.items.length ? (
        <List hasDividers aria-label="Risk revisions">
          {history.page.items.map(({ id, risk }) => (
            <ListItem key={id} label={<Text weight="semibold">Revision {risk.revision} · {risk.title}</Text>}
              description={<RiskSnapshot risk={risk} />} />
          ))}
        </List>
      ) : history.page && <Text as="p" color="secondary">No risk revisions recorded.</Text>}
      <ScopePageActions label="risk revisions" status={history.status} hasOlder={cursor !== null}
        load={() => void history.load(cursor)} />
    </VStack>
  );
}
