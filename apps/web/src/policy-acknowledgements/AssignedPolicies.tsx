import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { BackLink } from "../ui/layout/BackLink";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { policyCount, skippedNotice, type SkippedItem } from "../policies/batchNotice";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { parsePageParam } from "../shared/pageParam";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  ContentStack,
  EmptyState,
  Facts,
  InlineFacts,
  InlineRow,
  ListRow,
  Page,
  PageFailure,
  RecordPages,
  Rows,
  TightStack,
} from "../ui/layout";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { withoutTitleHeading } from "../ui/forms/markdownSource";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { SignatureInbox } from "../policies/DocumentSigning";
import AcknowledgeAllDialog from "./AcknowledgeAllDialog";
import { PolicyLanguageSwitch, usePolicyTextLanguage } from "../policies/PolicyTextLanguage";
import { assignmentTitle, policyLanguageName, textIn } from "../policies/secondText";
import {
  DEFAULT_AGREEMENT_STATEMENT,
  downloadAssignedPolicyPdf,
  listOutstandingAssignments,
  type AcknowledgeAllOutcome,
  type AcknowledgementSkipReason,
  type AssignedPolicy,
  type Assignment,
  type OutstandingAssignments,
} from "./transport";
import { useAssignedPolicies } from "./useAssignedPolicies";
import { saveBlob } from "../shared/download";
import { downloadFailureText } from "../shared/downloadFailure";

function parseAssignmentParam(search?: string): string | null {
  if (!search) return null;
  const value = new URLSearchParams(search).get("assignment");
  return value && value.trim().length > 0 ? value.trim() : null;
}

function buildAssignedPoliciesSearch(assignmentId: string | null, page = 1): string {
  const params = new URLSearchParams({ view: "assigned-policies" });
  if (page > 1) params.set("page", String(page));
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
  if (assignment.dueOn) {
    return <DueText date={assignment.dueOn} state="due_soon" size={size} />;
  }
  return <LifecycleText kind="policy_acknowledgement" state="pending" size={size} />;
}

function AssignmentDetail({
  detail,
  model,
  downloading,
  onDownload,
}: {
  detail: AssignedPolicy;
  model: ReturnType<typeof useAssignedPolicies>;
  downloading: boolean;
  /** `language` is the one the text is open in, for a policy with two. */
  onDownload: (language: string | undefined) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const heading = useRef<HTMLHeadingElement>(null);
  const { assignment, policy } = detail;
  const { language, setLanguage } = usePolicyTextLanguage(policy.secondText, assignment.acknowledgedLanguage);
  const text = textIn(policy, language);
  useRecordTitle(text.title);
  useLayoutEffect(() => {
    heading.current?.focus();
  }, [policy.revisionDigest]);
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

  const statusIncludesDueDate = assignment.acknowledgedAt === null && Boolean(policy.dueOn);

  return (
    <ContentStack as="section" aria-labelledby="assigned-revision-heading">
      <TightStack>
        <Heading id="assigned-revision-heading" level={2} ref={heading} tabIndex={-1}>
          {t("ack.assignedRevision")}
        </Heading>
        <InlineRow wrap="nowrap" fill="start" justify="between">
          <Heading level={3}>{text.title}</Heading>
          <Actions align="end">
            <IconButton
              label={t("ack.downloadPdf")}
              tooltip={t("ack.downloadPdf")}
              variant="ghost"
              icon={<Icon icon="oc:download" />}
              isLoading={downloading}
              onClick={() => onDownload(language)}
            />
          </Actions>
        </InlineRow>
        <Text type="supporting" color="secondary">
          <Trans
            ns="policies-risks-checks"
            i18nKey={assignment.roundNumber === null ? "ack.assignedPublished" : "ack.assignedRoundPublished"}
            values={{
              revision: formatInlineCount(policy.revision),
              round: assignment.roundNumber === null ? undefined : formatInlineCount(assignment.roundNumber),
            }}
            components={{ date: <CheckTimestamp value={policy.publishedAt} /> }}
          />
        </Text>
        {assignment.acknowledgedAt && (
          <Text type="supporting" color="secondary">
            <Trans
              ns="policies-risks-checks"
              i18nKey="ack.acknowledgedOn"
              components={{ date: <CheckTimestamp value={assignment.acknowledgedAt} /> }}
            />
            {assignment.acknowledgedLanguage && ` · ${t("policies.readInLanguage", { language: policyLanguageName(assignment.acknowledgedLanguage) })}`}
          </Text>
        )}
      </TightStack>

      <Facts
        placement="page"
        aria-label={t("ack.assignedMetadata")}
        items={[
          { label: t("ack.status"), value: dueOrStatus },
          { label: t("ack.effectiveFrom"), value: <DateText value={policy.effectiveFrom} /> },
          ...(!statusIncludesDueDate
            ? [
                {
                  label: t("ack.dueDate"),
                  value: policy.dueOn ? <DateText value={policy.dueOn} /> : t("ack.noDueDate"),
                },
              ]
            : []),
          {
            label: t("ack.fingerprint"),
            value: <Identifier value={policy.revisionDigest} label={t("ack.fingerprintLabel")} />,
          },
        ]}
      />

      {policy.secondText && (
        <PolicyLanguageSwitch second={policy.secondText} value={language} onChange={setLanguage} isDisabled={model.saving} />
      )}
      <MarkdownText text={withoutTitleHeading(text.content, text.title)} pictures={policy.pictures} />

      {model.error && <Banner role="alert" status="error" title={model.error} />}

      {assignment.acknowledgedAt === null && (
        <TightStack>
          <Text color="secondary">
            {t(language ? "ack.confirmAgreementInLanguage" : "ack.confirmAgreement", {
              statement: policy.agreementStatement === DEFAULT_AGREEMENT_STATEMENT
                ? t("ack.agreementStatement") : policy.agreementStatement,
              revision: formatInlineCount(policy.revision),
              ...(language ? { language: policyLanguageName(language) } : {}),
            })}
          </Text>
          <Actions stretchBelow="narrow">
            <Button
              label={t("ack.acknowledgeRevision")}
              variant="primary"
              isLoading={model.saving}
              onClick={() => model.acknowledge(language)}
            />
          </Actions>
        </TightStack>
      )}
    </ContentStack>
  );
}

const SKIP_KEYS: Record<AcknowledgementSkipReason, string> = {
  changed: "ack.changed",
  already_acknowledged: "ack.alreadyAcknowledged",
  unavailable: "ack.noLongerAssigned",
};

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
  const { t } = useTranslation("policies-risks-checks");
  const initialAssignmentId = useMemo(() => parseAssignmentParam(search), [search]);
  const page = useMemo(() => parsePageParam(new URLSearchParams(search).get("page")), [search]);
  const searchRef = useRef(search);
  searchRef.current = search;
  const handleAssignmentChange = useCallback(
    (assignmentId: string | null, options?: { replace?: boolean }) => {
      const currentPage = parsePageParam(new URLSearchParams(searchRef.current).get("page"));
      onNavigateSearch?.(buildAssignedPoliciesSearch(assignmentId, currentPage), {
        replace: options?.replace ?? true,
        settled: true,
      });
    },
    [onNavigateSearch],
  );
  const handlePageChange = useCallback((nextPage: number) => {
    onNavigateSearch?.(buildAssignedPoliciesSearch(parseAssignmentParam(searchRef.current), nextPage), { replace: true, settled: true });
  }, [onNavigateSearch]);
  const paging = useMemo(() => ({ page, onPageChange: handlePageChange }), [page, handlePageChange]);
  const model = useAssignedPolicies(access, onAccessChange, initialAssignmentId, handleAssignmentChange, paging);
  const { screen } = model;
  const rowButtons = useRef(new Map<string, HTMLButtonElement>());
  const rowListeners = useRef(new Map<string, RowListener>());
  const restoreRow = useRef<string | undefined>(undefined);
  const focusedRow = useRef<string | undefined>(undefined);
  const listHeading = useRef<HTMLHeadingElement>(null);
  const toast = useActionToast();
  /** The assignments still to acknowledge while the acknowledge-all dialog is open. */
  const [outstanding, setOutstanding] = useState<OutstandingAssignments | null>(null);
  const [readingOutstanding, setReadingOutstanding] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const incompletePdf = useIncompletePdf();
  /** What the last acknowledge-all skipped and why, until it is dismissed or acknowledge-all runs again. */
  const [skipped, setSkipped] = useState<SkippedItem[]>([]);
  const ackNotice = skippedNotice(
    t("ack.notAcknowledged", { count: skipped.length, value: formatInlineCount(skipped.length) }),
    skipped.map(({ title, reason }) => ({ title: title || t("ack.policyFallback"), reason: t(reason) })),
  );

  async function openAcknowledgeAll() {
    if (readingOutstanding) return;
    toast.clearFailures();
    setReadingOutstanding(true);
    try {
      setOutstanding(await listOutstandingAssignments(access, withRequestTimeout()));
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else if (failure instanceof ControlScopeError) onAccessChange();
      else toast.failed(t("ack.readAssignedFailed"));
    } finally {
      setReadingOutstanding(false);
    }
  }

  async function downloadPdf(assignmentId: string, language: string | undefined, allowMissingCharacters = false) {
    if (downloading) return;
    setDownloading(true);
    try {
      const file = await downloadAssignedPolicyPdf(assignmentId, withRequestTimeout(undefined, LARGE_DOWNLOAD_TIMEOUT_MS), allowMissingCharacters, language);
      saveBlob(file.blob, file.filename);
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else if (!incompletePdf.offer(failure, () => void downloadPdf(assignmentId, language, true))) {
        toast.failed(downloadFailureText(failure, t("ack.downloadFailed")), { retry: () => void downloadPdf(assignmentId, language) });
      }
    } finally {
      setDownloading(false);
    }
  }

  // The modal hosts Notifications until the list refresh unmounts it. Publish the
  // result after that commit, when the viewport is back in the workspace.
  const pendingConfirmation = useRef<string | null>(null);
  useEffect(() => {
    if (outstanding !== null || pendingConfirmation.current === null) return;
    const message = pendingConfirmation.current;
    pendingConfirmation.current = null;
    toast.done(message);
  }, [outstanding, toast]);

  function acknowledgedAll(outcome: AcknowledgeAllOutcome) {
    const titles = new Map((outstanding?.items ?? []).map((item) => [item.id, assignmentTitle(item)]));
    const left = outstanding ? outstanding.total - outstanding.items.length : 0;
    setOutstanding(null);
    setSkipped(outcome.skipped.map(({ id, reason }) => ({
      title: titles.get(id) ?? "",
      reason: SKIP_KEYS[reason],
    })));
    if (outcome.acknowledged.length > 0) {
      pendingConfirmation.current = left > 0
        ? t("ack.someConfirmed", { policies: policyCount(outcome.acknowledged.length), remaining: policyCount(left) })
        : t("ack.allConfirmed", { policies: policyCount(outcome.acknowledged.length) });
    }
    model.retry();
  }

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

  if (screen.kind === "loading") return <PageSkeleton kind="register" label={t("ack.loadingAssigned")} />;
  if (screen.kind === "error" || screen.kind === "unavailable") {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          title={
            screen.kind === "error" ? t("ack.loadAssignedFailed") : t("ack.assignedUnavailable")
          }
          onRetry={model.retry}
        />
      </Page>
    );
  }
  if (screen.kind === "list") {
    // The list holds one page; acknowledge-all reads every assignment still to acknowledge when it opens.
    // It is off only when the one page there is shows that nothing is left.
    const nothingWaits = screen.page.number === 1 && screen.page.nextBefore === null
      && screen.page.items.every((item) => item.acknowledgedAt !== null);
    return (
      <Page
        type="register"
        actions={screen.page.items.length > 0 ? (
          <Button
            label={t("ack.acknowledgeAll")}
            variant="secondary"
            isLoading={readingOutstanding}
            isDisabled={nothingWaits}
            tooltip={nothingWaits ? t("ack.noOutstanding") : undefined}
            onClick={() => void openAcknowledgeAll()}
          />
        ) : undefined}
        overlays={(
          <OverlayPresence value={outstanding}>
            {({ items, total }) => (
              <AcknowledgeAllDialog
                access={access}
                items={items}
                total={total}
                onClose={() => setOutstanding(null)}
                onDone={acknowledgedAll}
                onAccessChange={onAccessChange}
                returnFocusFallbackRef={listHeading}
              />
            )}
          </OverlayPresence>
        )}
      >
        <ContentStack>
          <SignatureInbox access={access} empty={!screen.page.items.length}>
            {(isBelowSection) => (
              <>
                {/* The page title names this list; its own heading shows only under another titled section. */}
                {isBelowSection ? (
                  <Heading id="assigned-policies-list" level={2} ref={listHeading} tabIndex={-1}>
                    {t("ack.assignedRevisions")}
                  </Heading>
                ) : (
                  <VisuallyHidden as="h2" id="assigned-policies-list" ref={listHeading} tabIndex={-1}>
                    {t("ack.assignedRevisions")}
                  </VisuallyHidden>
                )}
                {ackNotice && (
                  <Banner
                    status="info"
                    role="status"
                    title={ackNotice.title}
                    description={ackNotice.description}
                    isDismissable
                    onDismiss={() => setSkipped([])}
                  />
                )}
                {screen.page.items.length ? (
                  <Rows kind="records" aria-labelledby="assigned-policies-list">
                    {screen.page.items.map((item) => (
                      <ListRow
                        key={item.id}
                        title={
                          <WrittenText as="span" type="label" weight="semibold">
                            {assignmentTitle(item)}
                          </WrittenText>
                        }
                        buttonRef={bindRowButton(item.id)}
                        onActivate={() => {
                          restoreRow.current = item.id;
                          model.select(item);
                        }}
                        meta={
                          <InlineFacts
                            items={[
                              t("ack.revision", { number: formatInlineCount(item.revision) }),
                              item.roundNumber !== null ? t("ack.round", { number: formatInlineCount(item.roundNumber) }) : false,
                              <AssignmentStatusMark key="status" assignment={item} size="supporting" />,
                              item.acknowledgedAt ? (
                                <DateText key="acked" value={item.acknowledgedAt} />
                              ) : false,
                            ]}
                          />
                        }
                      />
                    ))}
                  </Rows>
                ) : (
                  <EmptyState
                    headingLevel={2}
                    variant="first-use"
                    hint={t("ack.noAssignedHint")}
                  >
                    {t("ack.noAssigned")}
                  </EmptyState>
                )}
                <RecordPages label={t("ack.assignedPages")} page={screen.page.number} hasMore={screen.page.nextBefore !== null}
                  pageSize={REGISTER_PAGE_SIZE} itemCount={screen.page.items.length}
                  isDisabled={model.pageRead === "loading"} onChange={(target) => handlePageChange(target)}
                  failure={model.pageRead === "error"
                    ? { title: t("ack.loadAssignmentsPageFailed"), onRetry: model.retryPage }
                    : undefined} />
              </>
            )}
          </SignatureInbox>
        </ContentStack>
      </Page>
    );
  }

  return (
    <Page type="register">
      <TightStack>
        <Actions>
          <BackLink isFlush label={t("ack.backToAssigned")} onClick={model.back} />
        </Actions>
        {screen.kind === "opening" && <RegionSkeleton label={t("ack.loadingAssignedRevision")} />}
        {screen.kind === "reading-error" && (
          <PageFailure
            kind="load"
            title={t("ack.loadAssignedRevisionFailed")}
            onRetry={model.retryDetail}
          />
        )}
        {screen.kind === "detail" && (
          <AssignmentDetail
            key={screen.detail.assignment.id}
            detail={screen.detail}
            model={model}
            downloading={downloading}
            onDownload={(language) => void downloadPdf(screen.detail.assignment.id, language)}
          />
        )}
      </TightStack>
      {incompletePdf.dialog}
    </Page>
  );
}
