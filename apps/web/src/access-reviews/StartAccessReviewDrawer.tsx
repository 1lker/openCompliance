import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { translate } from "../i18n/accessReviews";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { FileInput } from "@astryxdesign/core/FileInput";
import { ActionLink } from "../ui/layout/ActionLink";
import { Selector } from "@astryxdesign/core/Selector";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { firstProblem } from "../controls/formProblems";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { codePointLength, isRecord, isValidText, trimProgramText } from "../shared/decoders";
import { EMAIL_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DueText } from "../ui/status/DueText";
import { DateText } from "../ui/DateText";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { Actions, ContentStack, FilterBar, FilterFooter, InlineRow, TightStack, Tile } from "../ui/layout";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText } from "../ui/status/CoverageText";
import { Mark } from "../ui/marks/Mark";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { isRoleRestricted } from "../workspace-session/selectors";
import { accountFileProblem, downloadSampleAccounts } from "./accountFile";
import { accessReviewKeys } from "./queries";
import { systems, systemLabel } from "./systems";
import { availableSystems, INTERVALS, parsePastedAccounts, startAccessReview, type AccessReviewDetail, type AccessReviewSource, type EvidenceInterval } from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

type Field = "system" | "accounts" | "sourceNote" | "reviewer" | "dueOn";

/** The Repeat option of a review that is started once. */
const ONCE = "once";

/**
 * DESIGN.md pattern 2 (create form) and pattern 9 (member picker): starts a dated access review. The
 * accounts are frozen when it starts, from a live directory, workspace membership or an import.
 */

/** The first pasted row with a part longer than the server keeps, named by its row and the limit; else undefined. */
function longPastedRow({ accounts, lines }: ReturnType<typeof parsePastedAccounts>): string | undefined {
  const parts = [
    { key: "account", label: translate("fieldAccount"), max: TEXT_MAX },
    { key: "displayName", label: translate("fieldName"), max: EMAIL_MAX },
    { key: "role", label: translate("fieldRole"), max: TITLE_MAX },
  ] as const;
  for (const [index, row] of accounts.entries()) {
    for (const { key, label, max } of parts) {
      const value = row[key];
      if (value != null && codePointLength(value) > max) {
        return translate("rowLimit", { row: formatCount(lines[index]!), field: label, limit: formatCount(max) });
      }
    }
  }
  return undefined;
}
export default function StartAccessReviewDrawer({
  access,
  onClose,
  onStarted,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  onClose: () => void;
  onStarted: (detail: AccessReviewDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("access-reviews");
  const [systemName, setSystemName] = useState("");
  const [source, setSource] = useState<AccessReviewSource>("connected");
  const [systemQuery, setSystemQuery] = useState("");
  const [providers, setProviders] = useState<string[]>([]);
  const [failed, setFailed] = useState<string[]>([]);
  /** Whether the systems in `failed` were read and list nobody. */
  const [listsNobody, setListsNobody] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const remaining = providers.filter((id) => !failed.includes(id));
  const inventory = useQuery({
    queryKey: [...accessReviewKeys.all(access), "sources"],
    queryFn: ({ signal }) => availableSystems(access, withRequestTimeout(signal)),
    enabled: source === "connected",
    // Ask the server to refresh the status when a stored list expires while the drawer is open.
    refetchInterval: ({ state }) => {
      const deadlines = state.data?.flatMap((item) =>
        item.expiresAt && !item.expired ? [Date.parse(item.expiresAt)] : []);
      return deadlines?.length ? Math.max(1000, Math.min(...deadlines) - Date.now()) : false;
    },
  });
  const empty = source === "connected" && !inventory.isError && inventory.data?.length === 0;
  const retryInventory = source === "connected" && inventory.isError;
  const searchable = (inventory.data?.length ?? 0) > 8;
  const query = searchable ? systemQuery.trim().toLocaleLowerCase() : "";
  const visible = inventory.data?.filter(({ provider }) => systemLabel(provider).toLocaleLowerCase().includes(query));
  const [pasted, setPasted] = useState("");
  const [sourceNote, setSourceNote] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  /** The reviewer of each system that has one of its own, by provider. */
  const [systemReviewers, setSystemReviewers] = useState<Readonly<Record<string, string>>>({});
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [repeat, setRepeat] = useState<EvidenceInterval | typeof ONCE>(ONCE);
  // Only a list the server reads itself can be read again for the next review.
  const repeatable = source === "connected" || source === "workspace_members";
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  const importItem = useRef<HTMLButtonElement>(null);
  useEffect(() => () => mutation.current?.abort(), []);

  function refuse(failure?: ApiError) {
    onAuthFailure(failure);
    stopUnlessDeferred(onClose);
  }

  /** Each picker reports the members it was offered; the form accepts a member any of them returned. */
  const remember = useCallback((ids: ReadonlySet<string>) => {
    setReturned((known) => [...ids].every((id) => known.has(id)) ? known : new Set([...known, ...ids]));
  }, []);

  function selectSource(value: string) {
    if (value === "connected" || value === "workspace_members" || value === "csv" || value === "pasted_list") {
      setSource(value);
      setFailed([]);
      setProblems({});
      setError("");
    }
  }

  function submit(selected = providers) {
    if (mutation.current) return;
    const system = trimProgramText(systemName);
    const note = trimProgramText(sourceNote);
    const parsed = parsePastedAccounts(pasted);
    const next: Partial<Record<Field, string>> = {};
    if (!isValidText(system, TITLE_MAX) || system.includes("\n")) next.system = t("nameRequired");
    if (source === "connected" && !selected.length) next.accounts = t("systemRequired");
    if (source === "connected" && selected.some((id) => !inventory.data?.some((item) => item.provider === id))) {
      setProviders(selected.filter((id) => inventory.data?.some((item) => item.provider === id)));
      setFailed([]);
      next.accounts = t("connectionChanged");
    }
    if (source === "csv") {
      if (!file || file.size === 0) next.accounts = t("csvRequired");
      else if (file.size > 240_000) next.accounts = t("csvLimit");
    }
    if (source === "pasted_list") {
      const tooLong = longPastedRow(parsed);
      if (parsed.repeated) next.accounts = t("duplicate", { account: parsed.repeated });
      else if (parsed.accounts.length === 0) next.accounts = t("pasteRequired");
      else if (tooLong) next.accounts = tooLong;
      if (!isValidText(note, TEXT_MAX) || note.includes("\n")) next.sourceNote = t("sourceRequired");
    }
    if (!returned.has(reviewer)) next.reviewer = t("reviewerRequired");
    const assigned = Object.entries(systemReviewers).filter(([id, member]) => source === "connected" && selected.length > 1 && selected.includes(id) && member);
    if (!next.reviewer && assigned.some(([, member]) => !returned.has(member))) next.reviewer = t("reviewerRequired");
    if (!isControlDate(dueOn)) next.dueOn = t("dueRequired");
    setProblems(next);
    if (Object.keys(next).length || !dueOn) return;

    const due = dueOn;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();

    async function start() {
      const input = {
        systemName: system, source, reviewerMemberId: reviewer, dueOn: due,
        ...(assigned.length > 0 && { systemReviewers: Object.fromEntries(assigned) }),
        ...(repeatable && repeat !== ONCE && { repeat }),
        ...(source === "pasted_list" && { sourceNote: note, accounts: parsed.accounts }),
        ...(source === "connected" && { providers: selected }),
        ...(source === "csv" && file && { sourceNote: file.name, csv: await file.text() }),
      };
      const key = JSON.stringify(input);
      if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
      const signal = withRequestTimeout(controller.signal, source === "connected" ? 75_000 : undefined);
      return startAccessReview(access, input, requestKey.current.id, signal);
    }

    void start().then(
      (detail) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done(t("started"));
        onStarted(detail);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) refuse(failure);
        else if (failure instanceof ControlScopeError) refuse();
        else if (failure instanceof ApiError && failure.status === 424 && isRecord(failure.payload)
          && Array.isArray(failure.payload.failedSources)) {
          const unavailable = failure.payload.failedSources.filter((id): id is string => selected.includes(id));
          setProviders(selected);
          setFailed(unavailable);
          setListsNobody(code === "access_review_no_accounts");
          void inventory.refetch();
          setError(t(code === "access_review_no_accounts" ? "nobodyToReview" : "failedSystems", { systems: unavailable.map(systemLabel).join(", ") }));
        } else if (code === "collection_paused") {
          setError(t("paused"));
        } else if (code === "access_review_reviewer_not_eligible") {
          setProblems({ reviewer: t("activeReviewer") });
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError(t("requestReused"));
        } else if (source === "csv" && failure instanceof ApiError && failure.status === 413) {
          setProblems({ accounts: t("csvLimit") });
        } else if (source === "csv" && failure instanceof ApiError && accountFileProblem(failure)) {
          setProblems({ accounts: accountFileProblem(failure)! });
        } else if (failure instanceof ApiError && failure.status === 400) {
          setError(t("invalidReview"));
        } else {
          setError(t("startFailed"));
        }
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: problems[field] } : undefined;
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("startTitle")}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={() => {
        if (retryInventory) void inventory.refetch();
        else submit();
      }}
      isSubmitDisabled={source === "connected" && inventory.isPending}
      submitLabel={retryInventory ? t("retry") : failed.length ? t("retry") : t("start")}
      secondaryActions={failed.length > 0 && remaining.length > 0 ? (
        <Button label={t("startWith", { count: remaining.length, formattedCount: formatCount(remaining.length) })}
          variant="secondary" isDisabled={busy} onClick={() => submit(remaining)} />
      ) : undefined}
      isSubmitting={busy}
      isDirty={Boolean(systemName || pasted || sourceNote || reviewer || dueOn || repeat !== ONCE || source !== "connected" || providers.length || file)}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FormSection title={t("reviewSection")}>
      <TextInput
        label={t("reviewName")}
        placeholder={t("nameExample")}
        value={systemName}
        onChange={setSystemName}
        status={status("system")}
        isDisabled={busy}
      />
      <FieldPair>
      <PersonPicker
        access={access}
        role="operator"
        label={t("reviewer")}
        labelTooltip={t("noSelf")}
        value={reviewer}
        onChange={setReviewer}
        onReturnedIdsChange={remember}
        onAuthFailure={(failure) => refuse(failure)}
        status={status("reviewer")}
        isDisabled={busy}
      />
      <DateField label={t("dueDate")} value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
      </FieldPair>
      {repeatable && (
        <Selector
          label={t("repeat")}
          labelTooltip={t("repeatHint")}
          value={repeat}
          options={[{ value: ONCE, label: t("repeats.once") }, ...INTERVALS.map((value) => ({ value, label: t(`repeats.${value}`) }))]}
          onChange={(value) => setRepeat(INTERVALS.find((interval) => interval === value) ?? ONCE)}
          isDisabled={busy}
        />
      )}
      </FormSection>
      <FormSection title={t("scope")}>
      <SegmentedControl
        label={t("accountSource")} layout="fill" isDisabled={busy}
        value={source === "pasted_list" ? "csv" : source} onChange={selectSource}
      >
        <SegmentedControlItem value="connected" label={t("systems")} />
        <SegmentedControlItem value="workspace_members" label={t("members")} />
        <SegmentedControlItem ref={importItem} value="csv" label={t("import")} />
      </SegmentedControl>
      {source === "connected" && searchable && !retryInventory && (
        <FilterBar label={t("searchSystems")} count={providers.length ? t("selectedSystems", {
          count: providers.length, formattedCount: formatCount(providers.length),
        }) : undefined}>
          <TextInput type="search" isOptional startIcon="search" label={t("searchSystems")} isLabelHidden
            placeholder={t("searchSystems")} value={systemQuery} onChange={setSystemQuery} isDisabled={busy} />
        </FilterBar>
      )}
      {empty || retryInventory ? (
        <Tile>
          <ContentStack>
            <InlineRow>
              {systems.map((id) => (
                <Mark key={id} kind="connector" id={id} size="lg" inline>{null}</Mark>
              ))}
            </InlineRow>
            <TightStack>
              <Text weight="medium">{retryInventory ? t("systemsFailed") : t("noSystems")}</Text>
              <Text color="secondary">
                {retryInventory ? t("retryImport") : t("connectHint")}
              </Text>
            </TightStack>
            {empty && (
              <Actions align="start">
                <Button type="button" variant="secondary" label={t("importAccounts")} isDisabled={busy}
                  onClick={() => {
                    // The button leaves with the box it stands in, so the choice it made takes the focus.
                    importItem.current?.focus();
                    selectSource("csv");
                  }} />
                {!isRoleRestricted(access, "connectors") && (
                  <ActionLink href={workspaceHref("connectors")} label={t("setup")} />
                )}
              </Actions>
            )}
            {empty && problems.accounts && (
              <FieldStatus type="error" variant="detached" message={t("systemsOrImport")} />
            )}
          </ContentStack>
        </Tile>
      ) : source === "connected" && visible?.length === 0 ? (
        <Text color="secondary">{t("noMatchingSystems")}</Text>
      ) : source === "connected" && (
        <CheckboxList
          label={t("connected")} value={providers} isDisabled={busy}
          description={t("systemsHint")}
          status={status("accounts")}
          onChange={(ids) => {
            const hidden = providers.filter((id) => !visible?.some((item) => item.provider === id));
            setProviders([...new Set([...hidden, ...ids])]);
            setFailed([]);
            setError("");
            setProblems({});
          }}
        >
          {inventory.isPending && systems.map((id) => (
            <CheckboxListItem key={id} value={id} label={systemLabel(id)} isLoading />
          ))}
          {visible?.map(({ provider: id, health, coverage, collectedAt, expiresAt, expired }) => {
            const unhealthy = health === "degraded" || health === "failing";
            const hasDetail = collectedAt !== null || health !== "healthy" || coverage !== "complete" || failed.includes(id);
            return (
              <CheckboxListItem key={id} value={id} aria-label={systemLabel(id)} isDisabled={expired && !providers.includes(id)}
                label={<Mark kind="connector" id={id} inline>{systemLabel(id)}</Mark>}
                description={hasDetail && (
                  <InlineRow>
                    {unhealthy && <ConnectorHealthText state={health} size="supporting" />}
                    {health === "unchecked" && (
                      <ConnectorHealthText state="configured" size="supporting" appearance="plain" />
                    )}
                    {coverage !== "complete" && (
                      <CoverageText coverage={coverage === "incomplete" ? "partly_collected" : "not_started"}
                        appearance={unhealthy ? "plain" : "badge"} />
                    )}
                    {collectedAt && <Text type="supporting">{t("lastCollection")} <DateText value={collectedAt} /></Text>}
                    {expiresAt && (expired ? (
                      <DueText date={expiresAt} state="expired" size="supporting" isExact />
                    ) : (
                      <Text type="supporting">{t("expires")} <DateText value={expiresAt} withTime /></Text>
                    ))}
                    {expired && <Text type="supporting">{t("runAgain")}</Text>}
                    {!expired && failed.includes(id) && <Text type="supporting">{t(listsNobody ? "nobodyHoldsRole" : "accountsFailed")}</Text>}
                  </InlineRow>
                )} />
            );
          })}
        </CheckboxList>
      )}
      {source === "connected" && !retryInventory && visible && inventory.data && (
        <FilterFooter total={inventory.data.length} matching={visible.length} onClear={() => setSystemQuery("")} />
      )}
      {(source === "csv" || source === "pasted_list") && (
        <SegmentedControl label={t("importMethod")} size="sm" value={source} onChange={selectSource} isDisabled={busy}>
          <SegmentedControlItem value="csv" label={t("upload")} />
          <SegmentedControlItem value="pasted_list" label={t("paste")} />
        </SegmentedControl>
      )}
      {source === "csv" && (
        <TightStack>
          <FileInput
            label={t("accountList")} accept=".csv,text/csv" value={file} isDisabled={busy}
            description={t("csvColumns")}
            status={status("accounts")}
            onChange={(next) => { setFile(Array.isArray(next) ? next[0] ?? null : next); setProblems({}); }}
          />
          <Actions align="start" isFlush>
            <Button type="button" variant="ghost" label={t("csvSample")} isDisabled={busy} onClick={downloadSampleAccounts} />
          </Actions>
        </TightStack>
      )}
      {source === "pasted_list" && (
        <>
          <TextArea
            label={t("pastedList")}
            labelTooltip={t("pasteHint")}
            value={pasted}
            onChange={setPasted}
            status={status("accounts")}
            isDisabled={busy}
          />
          <TextInput
            label={t("sourceNote")}
            labelTooltip={t("sourceHint")}
            value={sourceNote}
            onChange={setSourceNote}
            status={status("sourceNote")}
            isDisabled={busy}
          />
        </>
      )}
      {source === "connected" && providers.length > 1 && (
        <FieldPair>
          {providers.map((id) => (
            <PersonPicker
              key={id}
              access={access}
              role="operator"
              label={t("systemReviewer", { system: systemLabel(id) })}
              placeholder={t("sameReviewer")}
              isOptional
              value={systemReviewers[id] ?? ""}
              onChange={(member) => setSystemReviewers((current) => ({ ...current, [id]: member }))}
              onReturnedIdsChange={remember}
              onAuthFailure={(failure) => refuse(failure)}
              isDisabled={busy}
            />
          ))}
        </FieldPair>
      )}
      </FormSection>
    </FormDrawer>
  );
}
