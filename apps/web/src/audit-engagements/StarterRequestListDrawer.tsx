import { translate, inlineCount } from "../i18n/auditEngagements";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
import { ContentStack, InlineFacts, InlineRow, PageFailure, RowSection, RowSections, TightStack } from "../ui/layout";
import { GroupMark, type GroupTone } from "../ui/layout/GroupMark";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { AuditRequestReadinessText } from "../ui/status/AuditRequestReadinessText";
import { auditEngagementKeys } from "./queries";
import {
  importRequests,
  listStarterLists,
  readStarterList,
  type AuditRequestListSummary,
  type ReadyRequest,
} from "./requestsTransport";
import type { AuditEngagement } from "./types";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

function kindLabels(): Record<ReadyRequest["kind"], string> {
  return {
    point_in_time: translate("oneDocumentOrSetting"),
    population: translate("completeListToSampleFrom"),
    sample: translate("recordsForSampledRows"),
  };
}

/** How many of a request's evidence items are current, among those a control lists. */
function itemsFact(request: ReadyRequest) {
  const adopted = request.items.filter((item) => item.state !== null && item.state !== "not_applicable");
  if (adopted.length === 0) return undefined;
  const current = adopted.filter((item) => item.state === "current" || item.state === "due_soon").length;
  return translate("currentOfQuantityCurrent", { current: inlineCount(current), quantity: translate("counts.evidenceItem", { count: adopted.length, value: formatCount(adopted.length) }) });
}

/** The groups of the list, in the order it shows them: what can be answered now first. */
const READINESS_GROUPS = [
  ["ready", "good"],
  ["due_soon", "neutral"],
  ["stale", "attention"],
  ["missing", "attention"],
  ["not_set_up", "idle"],
  ["not_applicable", "idle"],
] as const satisfies readonly (readonly [ReadyRequest["readiness"], GroupTone])[];

/** The ISO/IEC 27001 pack's framework: the list for every audit of that type, whichever pack it is tied to. */
const ISO_27001_FRAMEWORK = "iso-iec-27001";

/** The list to open on: the one for the engagement's framework, else for its audit type, else the first. */
function suggestedList(lists: readonly AuditRequestListSummary[] | undefined, engagement: AuditEngagement) {
  const listFor = (framework: string | undefined) =>
    lists?.find((list) => framework !== undefined && list.frameworks.includes(framework));
  return listFor(engagement.frameworkPack?.framework)
    ?? listFor(engagement.assuranceType?.startsWith("iso27001_") ? ISO_27001_FRAMEWORK : undefined)
    ?? lists?.[0];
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
  const { t: auditT } = useTranslation("audit-engagements");
  const lists = useQuery({
    queryKey: auditEngagementKeys.starterLists(access),
    queryFn: ({ signal }) => listStarterLists(withRequestTimeout(signal)),
  });
  const [listId, setListId] = useState<string | null>(null);
  const chosenId = listId ?? suggestedList(lists.data, engagement)?.id ?? null;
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
      else setError(auditT("theRequestsCouldNotBeAddedNothingWasAdded"));
    } finally {
      setBusy(false);
    }
  }

  const alreadyAdded = (list.data?.requests.length ?? 0) - offered.length;
  const { showMissing, missingStatus } = useMissingInput(list.data && offered.length > 0 && chosen.length === 0 ? ["requests", auditT("selectAtLeastOneRequest")] : null, isOpen);
  const content = failure ? (
    <PageFailure kind="load" title={auditT("theStarterListCouldNotBeLoaded")}
      onRetry={() => void (lists.isError ? lists.refetch() : list.refetch())} />
  ) : !list.data || !lists.data ? (
    <RegionSkeleton label={auditT("loadingTheStarterList")} rows={4} />
  ) : (
    <ContentStack>
      {lists.data.length > 1 && (
        <Selector label={auditT("list")} value={chosenId ?? undefined} isDisabled={busy}
          options={lists.data.map((option) => ({ value: option.id, label: option.name }))}
          onChange={(value) => { if (value) setListId(value); }} />
      )}
      <Text as="p" color="secondary">{auditT("requestsAnAuditorCommonlyMakesWrittenByThisProject")}</Text>
      {alreadyAdded > 0 && (
        <Text color="secondary">
          {translate("counts.requestFromThisListIsAlreadyOnTheEngagementAndIsNotOfferedAgain", { count: alreadyAdded, value: inlineCount(alreadyAdded) })}
        </Text>
      )}
      {offered.length === 0 ? (
        <EmptyState headingLevel={3} title={auditT("nothingLeftToAdd")}
          description={auditT("everyRequestFromThisListIsAlreadyOnThe")} />
      ) : (
        <>
          <InlineRow>
            <Text role="status" hasTabularNumbers>{auditT("selectionCount", { chosen: formatCount(chosen.length), total: formatCount(offered.length) })}</Text>
            <Button label={auditT("selectAll")} variant="ghost" isDisabled={busy || chosen.length === offered.length}
              onClick={() => setSelected(offered.map((request) => request.key))} />
            <Button label={auditT("clear")} variant="ghost" isDisabled={busy || chosen.length === 0}
              onClick={() => setSelected([])} />
          </InlineRow>
          <MissingNote status={missingStatus("requests")} />
          <RowSections aria-label={auditT("nameRequests", { name: list.data.name })}>
            {READINESS_GROUPS.map(([readiness, tone]) => {
              const group = offered.filter((request) => request.readiness === readiness);
              if (group.length === 0) return null;
              const label = auditT(`states.readiness.${readiness}`);
              const keys = new Set(group.map(({ key }) => key));
              return (
                <RowSection key={readiness} label={label} mark={<GroupMark tone={tone} />} count={group.length}>
                  <CheckboxList label={label} isLabelHidden isDisabled={busy}
                    value={chosen.filter((key) => keys.has(key))}
                    onChange={(value) => { setSelected([...chosen.filter((key) => !keys.has(key)), ...value]); setError(""); }}>
                    {group.map((request) => (
                      <CheckboxListItem key={request.key} value={request.key} align="first-line"
                        label={<Text as="span" weight="semibold" dir="auto">{request.title}</Text>}
                        description={(
                          <TightStack>
                            {request.detail && <Text color="secondary">{request.detail}</Text>}
                            <InlineFacts items={[
                              <AuditRequestReadinessText key="readiness" readiness={request.readiness} size="supporting" />,
                              itemsFact(request),
                              kindLabels()[request.kind],
                            ]} />
                          </TightStack>
                        )} />
                    ))}
                  </CheckboxList>
                </RowSection>
              );
            })}
          </RowSections>
        </>
      )}
    </ContentStack>
  );

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("addFromAStarterList")}
      subtitle={engagement.title}
      size="wide"
      onClose={onClose}
      onSubmit={offered.length > 0 ? () => void submit() : undefined}
      submitLabel={chosen.length > 0 ? auditT("addQuantity", { quantity: translate("counts.request", { count: chosen.length, value: formatCount(chosen.length) }) }) : auditT("addRequests")}
      cancelLabel={list.data && offered.length === 0 ? auditT("close") : auditT("cancel")}
      isSubmitting={busy}
      isSubmitDisabled={!list.data}
      isDirty={selected !== null}
      onMissing={showMissing}
      error={error || undefined}
    >
      {content}
    </FormDrawer>
  );
}
