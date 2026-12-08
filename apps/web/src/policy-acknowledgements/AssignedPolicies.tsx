import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, Page, Rows, TableRowButton, TightStack } from "../ui/layout";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { views } from "../workspace-nav";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import type { AssignedPolicy, Assignment } from "./transport";
import { useAssignedPolicies } from "./useAssignedPolicies";

function parseAssignmentParam(search?: string): string | null {
  if (!search) return null;
  const value = new URLSearchParams(search).get("assignment");
  return value && value.trim().length > 0 ? value.trim() : null;
}

function buildAssignedPoliciesSearch(assignmentId: string | null): string {
  const params = new URLSearchParams({ view: "assigned-policies" });
  if (assignmentId) params.set("assignment", assignmentId);
  return `?${params}`;
}

function AssignmentStatusMark({ assignment, size = "body" }: { assignment: Assignment; size?: "body" | "supporting" }) {
  if (assignment.acknowledgedAt !== null || assignment.state === "acknowledged") {
    return <LifecycleText kind="policy_acknowledgement" state="acknowledged" size={size} />;
  }
  if (assignment.state === "overdue" && assignment.dueOn) {
    return <DueText date={assignment.dueOn} state="overdue" size={size} />;
  }
  return <LifecycleText kind="policy_acknowledgement" state="pending" size={size} />;
}

function AssignmentDetail({
  detail,
  model,
}: {
  detail: AssignedPolicy;
  model: ReturnType<typeof useAssignedPolicies>;
}) {
  const [confirming, setConfirming] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const confirmHeading = useRef<HTMLHeadingElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const { assignment, policy } = detail;
  useRecordTitle(policy.title);
  useLayoutEffect(() => {
    heading.current?.focus();
  }, [policy.revisionDigest]);
  useLayoutEffect(() => {
    if (confirming) confirmHeading.current?.focus();
  }, [confirming]);
  useLayoutEffect(() => {
    if (assignment.acknowledgedAt) heading.current?.focus();
  }, [assignment.acknowledgedAt]);

  const dueOrStatus =
    assignment.acknowledgedAt !== null ? (
      <LifecycleText kind="policy_acknowledgement" state="acknowledged" />
    ) : assignment.state === "overdue" && policy.dueOn ? (
      <DueText date={policy.dueOn} state="overdue" />
    ) : policy.dueOn ? (
      <DueText date={policy.dueOn} state="due_soon" />
    ) : (
      <LifecycleText kind="policy_acknowledgement" state="pending" />
    );

  return (
    <ContentStack as="section" aria-labelledby="assigned-revision-heading">
      <TightStack>
        <Heading id="assigned-revision-heading" level={2} ref={heading} tabIndex={-1}>
          Assigned policy revision
        </Heading>
        <Heading level={3}>{policy.title}</Heading>
        <Text type="supporting" color="secondary">
          Revision {policy.revision}
          {assignment.roundNumber !== null ? ` · Round ${assignment.roundNumber}` : ""} · Published{" "}
          <CheckTimestamp value={policy.publishedAt} />
        </Text>
        {assignment.acknowledgedAt && (
          <Text type="supporting" color="secondary">
            Acknowledged on <CheckTimestamp value={assignment.acknowledgedAt} />
          </Text>
        )}
      </TightStack>

      <Facts
        placement="page"
        aria-label="Assigned policy metadata"
        items={[
          { label: "Status", value: dueOrStatus },
          { label: "Effective from", value: <DateText value={policy.effectiveFrom} /> },
          {
            label: "Due date",
            value: policy.dueOn ? <DateText value={policy.dueOn} /> : "No due date",
          },
          {
            label: "Version digest",
            value: <Identifier value={policy.revisionDigest} label="policy version digest" />,
          },
        ]}
      />

      <WrittenText as="p" dir="auto">
        {policy.content}
      </WrittenText>

      {model.error && <Banner role="alert" status="error" title={model.error} />}

      {assignment.acknowledgedAt === null &&
        (confirming ? (
          <ContentStack as="section" aria-labelledby="confirm-policy-acknowledgement">
            <Heading level={3} id="confirm-policy-acknowledgement" tabIndex={-1} ref={confirmHeading}>
              Confirm acknowledgement
            </Heading>
            <Text color="secondary">
              {policy.agreementStatement} Confirming records your acknowledgement of revision {policy.revision}.
            </Text>
            <Actions>
              <Button
                label="Confirm acknowledgement"
                variant="primary"
                isLoading={model.saving}
                onClick={model.acknowledge}
              />
              <Button
                label="Cancel"
                variant="ghost"
                isDisabled={model.saving}
                onClick={() => {
                  setConfirming(false);
                  window.requestAnimationFrame(() => trigger.current?.focus());
                }}
              />
            </Actions>
          </ContentStack>
        ) : (
          <TightStack>
            <Text color="secondary">{policy.agreementStatement}</Text>
            <Actions>
              <Button
                label="Acknowledge revision"
                ref={trigger}
                variant="primary"
                onClick={() => setConfirming(true)}
              />
            </Actions>
          </TightStack>
        ))}
    </ContentStack>
  );
}

type RowListener = { el: HTMLButtonElement; onFocus: () => void; onBlur: (event: FocusEvent) => void };

export default function AssignedPolicies({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search?: string;
  onNavigateSearch?: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const initialAssignmentId = useMemo(() => parseAssignmentParam(search), [search]);
  const handleAssignmentChange = useCallback(
    (assignmentId: string | null, options?: { replace?: boolean }) => {
      onNavigateSearch?.(buildAssignedPoliciesSearch(assignmentId), {
        replace: options?.replace ?? true,
        settled: true,
      });
    },
    [onNavigateSearch],
  );
  const model = useAssignedPolicies(access, onAccessChange, initialAssignmentId, handleAssignmentChange);
  const { screen } = model;
  const rowButtons = useRef(new Map<string, HTMLButtonElement>());
  const rowListeners = useRef(new Map<string, RowListener>());
  const restoreRow = useRef<string | undefined>(undefined);
  const focusedRow = useRef<string | undefined>(undefined);
  const listHeading = useRef<HTMLHeadingElement>(null);

  function bindRowButton(id: string) {
    return (element: HTMLButtonElement | null) => {
      const prev = rowListeners.current.get(id);
      if (prev?.el === element) return;
      if (prev) {
        prev.el.removeEventListener("focus", prev.onFocus);
        prev.el.removeEventListener("blur", prev.onBlur);
        rowListeners.current.delete(id);
      }
      if (element) {
        const onFocus = () => {
          focusedRow.current = id;
        };
        const onBlur = (event: FocusEvent) => {
          if (event.relatedTarget && event.relatedTarget !== document.body && focusedRow.current === id) {
            focusedRow.current = undefined;
          }
        };
        element.addEventListener("focus", onFocus);
        element.addEventListener("blur", onBlur);
        rowListeners.current.set(id, { el: element, onFocus, onBlur });
        rowButtons.current.set(id, element);
      } else {
        rowButtons.current.delete(id);
      }
    };
  }

  useLayoutEffect(() => {
    if (screen.kind !== "list") return;
    const row = restoreRow.current ?? (document.activeElement === document.body ? focusedRow.current : undefined);
    restoreRow.current = undefined;
    if (!row) return;
    focusedRow.current = undefined;
    (rowButtons.current.get(row) ?? listHeading.current)?.focus();
  }, [screen]);

  if (screen.kind === "loading") return <PageSkeleton kind="register" label="Loading assigned policies" />;
  if (screen.kind === "error" || screen.kind === "unavailable") {
    return (
      <Page type="register">
        <Banner
          role="alert"
          status="error"
          title={
            screen.kind === "error" ? "Could not load assigned policies." : "Assigned policies are unavailable."
          }
          endContent={<Button label="Retry" onClick={model.retry} />}
        />
      </Page>
    );
  }
  if (screen.kind === "list") {
    return (
      <Page type="register">
        <ContentStack>
          <Heading id="assigned-policies-list" level={2} ref={listHeading} tabIndex={-1}>
            Assigned policy revisions
          </Heading>
          {screen.page.items.length ? (
            <Rows kind="records" aria-labelledby="assigned-policies-list">
              {screen.page.items.map((item) => (
                <ListItem
                  key={item.id}
                  label={
                    <TableRowButton
                      label={item.title}
                      buttonRef={bindRowButton(item.id)}
                      onClick={() => {
                        restoreRow.current = item.id;
                        model.select(item);
                      }}
                    >
                      <WrittenText as="span" type="label" weight="semibold">
                        {item.title}
                      </WrittenText>
                    </TableRowButton>
                  }
                  description={
                    <InlineFacts
                      items={[
                        `Revision ${item.revision}`,
                        item.roundNumber !== null ? `Round ${item.roundNumber}` : false,
                        <AssignmentStatusMark key="status" assignment={item} size="supporting" />,
                        item.acknowledgedAt ? (
                          <>
                            Acknowledged <DateText value={item.acknowledgedAt} />
                          </>
                        ) : item.state !== "overdue" && item.dueOn ? (
                          <DueText key="due" date={item.dueOn} state="due_soon" size="supporting" />
                        ) : false,
                      ]}
                    />
                  }
                />
              ))}
            </Rows>
          ) : (
            <EmptyState
              title="No assigned policies"
              headingLevel={2}
              description="Your compliance team assigns policies to you here for acknowledgement. Requests for evidence wait in My work."
              actions={
                <Link href={views["my-work"].href} hasUnderline>
                  Open My work
                </Link>
              }
            />
          )}
          {model.paging === "error" && (
            <Banner status="error" role="alert" title="Could not load older assignments." />
          )}
          {screen.page.nextBefore !== null && (
            <Actions>
              <Button
                label={model.paging === "error" ? "Retry" : "Load older assignments"}
                variant="secondary"
                isLoading={model.paging === "loading"}
                onClick={model.loadOlder}
              />
            </Actions>
          )}
        </ContentStack>
      </Page>
    );
  }

  return (
    <Page type="register">
      <ContentStack>
        <Actions>
          <Button label="Back to assigned policies" variant="ghost" onClick={model.back} />
        </Actions>
        {screen.kind === "opening" && <RegionSkeleton label="Loading assigned policy revision" />}
        {screen.kind === "reading-error" && (
          <Banner
            role="alert"
            status="error"
            title="Could not load the assigned revision."
            endContent={<Button label="Retry" onClick={model.retryDetail} />}
          />
        )}
        {screen.kind === "detail" && (
          <AssignmentDetail key={screen.detail.assignment.id} detail={screen.detail} model={model} />
        )}
      </ContentStack>
    </Page>
  );
}
