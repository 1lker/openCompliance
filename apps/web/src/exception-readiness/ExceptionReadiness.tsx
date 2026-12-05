import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { ExceptionsSnapshot } from "../overview-workflow/workflowState";
import { CheckTimestamp } from "../WorkspaceOverview";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { expiryLabel } from "../ui/status/ExceptionStateText";
import { exceptionHref, exceptionKey, type ExceptionRow } from "./transport";
import { useExceptionReadiness } from "./useExceptionReadiness";

const states: Record<ExceptionRow["state"], string> = {
  pending: "Pending decision",
  approved: "Approved",
  rejected: "Rejected",
  expired: "Expired",
  lapsed: "Lapsed undecided",
  undecidable: "Can no longer be decided",
};

export default function ExceptionReadiness({
  access,
  onAccessChange,
  onSnapshot,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: ExceptionsSnapshot) => void;
}) {
  const model = useExceptionReadiness(access, onAccessChange);
  const { scope, shown, status, retrying } = model;

  useEffect(() => {
    if (!onSnapshot) return;
    if (status === "unavailable") {
      onSnapshot({ phase: "unavailable" });
      return;
    }
    if (status === "error" && !shown) {
      onSnapshot({ phase: "error" });
      return;
    }
    if (shown) {
      const firstOpen =
        shown.scope === "open"
          ? shown.exceptions.find((item) => item.state === "pending") ?? shown.exceptions[0]
          : undefined;
      onSnapshot({
        phase: "ready",
        pending: shown.counts.pending,
        approved: shown.counts.approved,
        firstOpenHref: firstOpen ? exceptionHref(firstOpen) : undefined,
      });
      return;
    }
    onSnapshot({ phase: "loading" });
  }, [onSnapshot, shown, status]);

  return (
    <VStack
      as="section"
      aria-labelledby="exception-readiness-heading"
      gap={2}
      className="overview-workflow-section"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
        <Heading level={2} id="exception-readiness-heading" ref={model.heading} tabIndex={-1}>
          Exception readiness
        </Heading>
        <HStack gap={1.5} wrap="wrap" vAlign="center">
          <Button
            label="Open"
            size="sm"
            aria-pressed={scope === "open"}
            variant={scope === "open" ? "secondary" : "ghost"}
            onClick={() => model.choose("open")}
          />
          <Button
            label="Closed"
            size="sm"
            aria-pressed={scope === "closed"}
            variant={scope === "closed" ? "secondary" : "ghost"}
            onClick={() => model.choose("closed")}
          />
        </HStack>
      </HStack>

      {status === "loading" && !shown && <Spinner label="Loading exceptions" />}
      {status === "unavailable" && (
        <Banner role="alert" status="warning" title="Exception readiness is unavailable." />
      )}
      {status === "error" && (
        <Banner
          role="alert"
          status="error"
          title={shown ? "Could not load more exceptions." : "Could not load exceptions."}
        />
      )}
      {shown && (
        <Panel>
          <VStack gap={3}>
          <MetadataList label={{ position: "top" }} columns="multi">
            <MetadataListItem label="Pending decision">{shown.counts.pending}</MetadataListItem>
            <MetadataListItem label="Approved">{shown.counts.approved}</MetadataListItem>
            <MetadataListItem label="Rejected">{shown.counts.rejected}</MetadataListItem>
            <MetadataListItem label="Expired">{shown.counts.expired}</MetadataListItem>
            <MetadataListItem label="Lapsed undecided">{shown.counts.lapsed}</MetadataListItem>
            <MetadataListItem label="Can no longer be decided">{shown.counts.undecidable}</MetadataListItem>
            <MetadataListItem label="As of">
              <CheckTimestamp value={shown.asOf} />
            </MetadataListItem>
          </MetadataList>
          {shown.exceptions.length ? (
            <List aria-label="Exceptions" density="compact" hasDividers edge="flush">
              {shown.exceptions.map((item) => {
                const key = exceptionKey(item);
                const expiry = expiryLabel(item.state);
                return (
                  <ListItem
                    key={key}
                    label={
                      <Link
                        href={exceptionHref(item)}
                        hasUnderline
                        className="overview-prewrap-link"
                        onClick={(event) => model.record(event, item)}
                        ref={(element) => {
                          if (element) model.links.current.set(key, element);
                          else model.links.current.delete(key);
                        }}
                      >
                        {item.checkTitle}
                      </Link>
                    }
                    description={
                      <VStack gap={1}>
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <Text type="supporting">Pinned check result</Text>
                          <CheckResultBadge result={item.pinnedCheckResult} />
                        </HStack>
                        <Text type="supporting" color="secondary">
                          Exception state · {states[item.state]} · Recorded decision ·{" "}
                          {item.recordedDecision ? states[item.recordedDecision] : "None recorded"}
                        </Text>
                        <Text type="supporting" color="secondary">
                          {expiry && <>{expiry} <CheckTimestamp value={item.expiresAt} /> ·{" "}</>}
                          {item.hasVerifiedRetest ? "Verified retest recorded" : "No verified retest"}
                        </Text>
                        <Person person={item.owner} secondary="Owner" operator={item.ownerActive} />
                      </VStack>
                    }
                  />
                );
              })}
            </List>
          ) : (
            <Text as="p" color="secondary">
              {scope === "open" ? "No open exceptions." : "No closed exceptions."}
            </Text>
          )}
          </VStack>
        </Panel>
      )}
      {(shown?.nextAfter || status === "error" || retrying) && (
        <VStack hAlign="start">
          <Button
            ref={model.pager}
            label={status === "error" || retrying ? "Retry loading exceptions" : "Load more exceptions"}
            variant="secondary"
            size="sm"
            isLoading={status === "loading"}
            onClick={status === "error" ? model.retry : model.more}
          />
        </VStack>
      )}
    </VStack>
  );
}
