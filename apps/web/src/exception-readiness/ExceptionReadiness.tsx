import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { CheckResult, CheckTimestamp } from "../WorkspaceOverview";
import { exceptionHref, exceptionKey, type ExceptionRow } from "./transport";
import { useExceptionReadiness } from "./useExceptionReadiness";

const states: Record<ExceptionRow["state"], string> = {
  pending: "Pending decision", approved: "Approved", rejected: "Rejected", expired: "Expired",
};

export default function ExceptionReadiness({ access, onAccessChange }: { access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void }) {
  const model = useExceptionReadiness(access, onAccessChange);
  const { scope, shown, status, retrying } = model;

  return (
    <VStack as="section" aria-labelledby="exception-readiness-heading" gap={3} style={{ overflowWrap: "anywhere" }}>
      <Heading level={2} id="exception-readiness-heading" ref={model.heading} tabIndex={-1}>Exception readiness</Heading>
      <HStack gap={2} wrap="wrap">
        <Button label="Open" aria-pressed={scope === "open"} variant={scope === "open" ? "secondary" : "ghost"}
          onClick={() => model.choose("open")} />
        <Button label="Closed" aria-pressed={scope === "closed"} variant={scope === "closed" ? "secondary" : "ghost"}
          onClick={() => model.choose("closed")} />
      </HStack>
      {status === "loading" && !shown && <Spinner label="Loading exceptions" />}
      {status === "unavailable" && <Banner role="alert" status="warning" title="Exception readiness is unavailable." />}
      {status === "error" && <Banner role="alert" status="error" title={shown ? "Could not load more exceptions." : "Could not load exceptions."} />}
      {shown && (
        <>
          <MetadataList label={{ position: "top" }} columns="multi">
            <MetadataListItem label="Pending decision">{shown.counts.pending}</MetadataListItem>
            <MetadataListItem label="Approved">{shown.counts.approved}</MetadataListItem>
            <MetadataListItem label="Rejected">{shown.counts.rejected}</MetadataListItem>
            <MetadataListItem label="Expired">{shown.counts.expired}</MetadataListItem>
            <MetadataListItem label="As of (UTC)"><CheckTimestamp value={shown.asOf} /></MetadataListItem>
          </MetadataList>
          {shown.exceptions.length ? (
            <List aria-label="Exceptions" density="compact" hasDividers>
              {shown.exceptions.map((item) => {
                const key = exceptionKey(item);
                return (
                  <ListItem key={key} label={(
                    <Link href={exceptionHref(item)} hasUnderline style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
                      onClick={(event) => model.record(event, item)} ref={(element) => {
                        if (element) model.links.current.set(key, element);
                        else model.links.current.delete(key);
                      }}>{item.checkTitle}</Link>
                  )} description={(
                    <VStack gap={1}>
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        <Text type="supporting">Pinned check result</Text>
                        <CheckResult status={item.pinnedCheckResult} />
                      </HStack>
                      <Text type="supporting">Exception state · {states[item.state]}</Text>
                      <Text type="supporting">Recorded decision · {item.recordedDecision ? states[item.recordedDecision] : "None recorded"}</Text>
                      <Text type="supporting">Expires <CheckTimestamp value={item.expiresAt} /></Text>
                      <Text type="supporting">Owner <Code>{item.ownerMemberId}</Code>{item.ownerActive ? "" : " (inactive)"}</Text>
                      <Text type="supporting">{item.hasVerifiedRetest ? "Verified retest recorded" : "No verified retest"}</Text>
                    </VStack>
                  )} />
                );
              })}
            </List>
          ) : <Text as="p" color="secondary">{scope === "open" ? "No open exceptions." : "No closed exceptions."}</Text>}
        </>
      )}
      {(shown?.nextAfter || status === "error" || retrying) && (
        <VStack hAlign="start">
          <Button ref={model.pager} label={status === "error" || retrying ? "Retry loading exceptions" : "Load more exceptions"}
            variant="secondary" isLoading={status === "loading"} onClick={status === "error" ? model.retry : model.more} />
        </VStack>
      )}
    </VStack>
  );
}
