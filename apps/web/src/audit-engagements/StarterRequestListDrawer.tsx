import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack, InlineFacts, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { AuditRequestReadinessText } from "../ui/status/AuditRequestReadinessText";
import { auditEngagementKeys } from "./queries";
import {
  importRequests,
  listStarterLists,
  readStarterList,
  type ReadyRequest,
} from "./requestsTransport";
import type { AuditEngagement } from "./types";

const KIND_LABELS: Record<ReadyRequest["kind"], string> = {
  point_in_time: "One document or setting",
  population: "Complete list to sample from",
  sample: "Records for sampled rows",
};

function plural(count: number, one: string, many = `${one}s`) {
  return `${count.toLocaleString("en")} ${count === 1 ? one : many}`;
}

/** How many of a request's evidence items are current, among those a control lists. */
function itemsFact(request: ReadyRequest) {
  const adopted = request.items.filter((item) => item.state !== null && item.state !== "not_applicable");
  if (adopted.length === 0) return undefined;
  const current = adopted.filter((item) => item.state === "current" || item.state === "due_soon").length;
  return `${current} of ${plural(adopted.length, "evidence item")} current`;
}

const COUNT_LABELS: [ReadyRequest["readiness"], string][] = [
  ["ready", "ready"],
  ["due_soon", "due soon"],
  ["stale", "stale"],
  ["missing", "missing evidence"],
  ["not_set_up", "no control covers"],
  ["not_applicable", "not applicable"],
];

/** How the requests still on offer stand, so the counts never describe ones already added. */
function countsFacts(requests: readonly ReadyRequest[]) {
  return COUNT_LABELS.map(([readiness, label]) => {
    const count = requests.filter((request) => request.readiness === readiness).length;
    return count > 0 && `${count} ${label}`;
  });
}

/**
 * Add requests an auditor commonly makes, from a list this build ships, to the engagement before the audit team
 * sends theirs. Each request shows how ready the workspace's evidence is to answer it.
 */
export function StarterRequestListDrawer({ access, engagement, existingKeys, isOpen, onClose, onAdded, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  /** Import keys the engagement already holds: those requests are not offered again. */
  existingKeys: ReadonlySet<string>;
  isOpen: boolean;
  onClose: () => void;
  onAdded: (result: { created: number; skipped: number }) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const lists = useQuery({
    queryKey: auditEngagementKeys.starterLists(access),
    queryFn: ({ signal }) => listStarterLists(withRequestTimeout(signal)),
  });
  const [listId, setListId] = useState<string | null>(null);
  const chosenId = listId ?? lists.data?.[0]?.id ?? null;
  const list = useQuery({
    queryKey: auditEngagementKeys.starterList(access, chosenId ?? ""),
    queryFn: ({ signal }) => readStarterList(chosenId ?? "", withRequestTimeout(signal)),
    enabled: chosenId !== null,
  });
  const offered = useMemo(
    () => list.data?.requests.filter((request) => !existingKeys.has(request.key)) ?? [],
    [list.data, existingKeys],
  );
  const [selected, setSelected] = useState<string[] | null>(null);
  // Nothing starts selected, as with common risks; a different list starts over.
  useEffect(() => setSelected(null), [chosenId]);
  const chosen = selected ?? [];
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const failure = lists.error ?? list.error;
  useEffect(() => {
    if (failure && isAuthError(failure)) onAuthFailure(failure);
  }, [failure, onAuthFailure]);

  async function submit() {
    if (chosen.length === 0 || busy) return;
    const rows = offered.filter((request) => chosen.includes(request.key)).map((request) => ({
      key: request.key,
      title: request.title,
      ...(request.detail ? { detail: request.detail } : {}),
    }));
    setBusy(true);
    setError("");
    try {
      onAdded(await importRequests(access, engagement.id, rows, withRequestTimeout()));
    } catch (failure_: unknown) {
      if (isAuthError(failure_)) onAuthFailure(failure_);
      else setError("The requests could not be added. Nothing was added. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const alreadyAdded = (list.data?.requests.length ?? 0) - offered.length;
  const content = failure ? (
    <PageFailure kind="load" title="The starter list could not be loaded"
      onRetry={() => void (lists.isError ? lists.refetch() : list.refetch())} />
  ) : !list.data || !lists.data ? (
    <RegionSkeleton label="Loading the starter list" rows={4} />
  ) : (
    <ContentStack>
      {lists.data.length > 1 && (
        <Selector label="List" value={chosenId ?? undefined} isDisabled={busy}
          options={lists.data.map((option) => ({ value: option.id, label: option.name }))}
          onChange={(value) => { if (value) setListId(value); }} />
      )}
      <TightStack>
        <Text as="p" color="secondary">
          Requests an auditor commonly makes, written by this project. Each shows how ready your evidence is, from the
          evidence items your controls list. They are added as open requests, and the audit team can add their own.
        </Text>
        {offered.length > 0 && <InlineFacts items={countsFacts(offered)} />}
      </TightStack>
      {alreadyAdded > 0 && (
        <Text color="secondary">
          {alreadyAdded === 1 ? "1 request from this list is already on the engagement and is not offered again."
            : `${alreadyAdded} requests from this list are already on the engagement and are not offered again.`}
        </Text>
      )}
      {offered.length === 0 ? (
        <EmptyState headingLevel={3} title="Nothing left to add"
          description="Every request from this list is already on the engagement." />
      ) : (
        <>
          <InlineRow>
            <Text role="status" hasTabularNumbers>{chosen.length} of {offered.length} selected</Text>
            <Button label="Select all" variant="ghost" isDisabled={busy || chosen.length === offered.length}
              onClick={() => setSelected(offered.map((request) => request.key))} />
            <Button label="Clear" variant="ghost" isDisabled={busy || chosen.length === 0}
              onClick={() => setSelected([])} />
          </InlineRow>
          <CheckboxList label={`${list.data.name} requests`} isLabelHidden hasDividers isDisabled={busy}
            value={chosen} onChange={(value) => { setSelected(value); setError(""); }}>
            {offered.map((request) => (
              <CheckboxListItem key={request.key} value={request.key} align="first-line"
                label={<Text as="span" weight="semibold" dir="auto">{request.title}</Text>}
                description={(
                  <TightStack>
                    {request.detail && <Text color="secondary">{request.detail}</Text>}
                    <InlineFacts items={[
                      <AuditRequestReadinessText key="readiness" readiness={request.readiness} size="supporting" />,
                      itemsFact(request),
                      KIND_LABELS[request.kind],
                    ]} />
                  </TightStack>
                )} />
            ))}
          </CheckboxList>
        </>
      )}
    </ContentStack>
  );

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Add from a starter list"
      subtitle={list.data?.name ?? engagement.title}
      size="wide"
      onClose={onClose}
      onSubmit={offered.length > 0 ? () => void submit() : undefined}
      submitLabel={chosen.length > 0 ? `Add ${plural(chosen.length, "request")}` : "Add requests"}
      cancelLabel={list.data && offered.length === 0 ? "Close" : "Cancel"}
      isSubmitting={busy}
      isSubmitDisabled={!list.data}
      isDirty={selected !== null}
      disabledReason={list.data && offered.length > 0 && chosen.length === 0 ? "Select at least one request." : undefined}
      error={error || undefined}
    >
      {content}
    </FormDrawer>
  );
}
