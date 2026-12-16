import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Card } from "@astryxdesign/core/Card";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { FileInput } from "@astryxdesign/core/FileInput";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { firstProblem } from "../controls/formProblems";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { codePointLength, isRecord, isValidText, trimProgramText } from "../shared/decoders";
import { EMAIL_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { Mark } from "../ui/marks/Mark";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { isRoleRestricted } from "../workspace-session/selectors";
import { accessReviewKeys } from "./queries";
import { systems, systemLabel } from "./systems";
import { availableSystems, parsePastedAccounts, startAccessReview, type AccessReviewDetail, type AccessReviewSource } from "./transport";

type Field = "system" | "accounts" | "sourceNote" | "reviewer" | "dueOn";

/**
 * DESIGN.md pattern 2 (create form) and pattern 9 (member picker): starts a dated access review. The
 * accounts are frozen when it starts, from a live directory, workspace membership or an import.
 */

/** The first pasted row with a part longer than the server keeps, named by its row and the limit; else undefined. */
function longPastedRow({ accounts, lines }: ReturnType<typeof parsePastedAccounts>): string | undefined {
  const parts = [
    { key: "account", label: "account", max: TEXT_MAX },
    { key: "displayName", label: "name", max: EMAIL_MAX },
    { key: "role", label: "role", max: TITLE_MAX },
  ] as const;
  for (const [index, row] of accounts.entries()) {
    for (const { key, label, max } of parts) {
      const value = row[key];
      if (value != null && codePointLength(value) > max) {
        return `Row ${lines[index]}: the ${label} is longer than ${max.toLocaleString("en-US")} characters.`;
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
  const [systemName, setSystemName] = useState("");
  const [source, setSource] = useState<AccessReviewSource>("connected");
  const [providers, setProviders] = useState<string[]>([]);
  const [failed, setFailed] = useState<string[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const remaining = providers.filter((id) => !failed.includes(id));
  const inventory = useQuery({
    queryKey: [...accessReviewKeys.all(access), "sources"],
    queryFn: ({ signal }) => availableSystems(access, withRequestTimeout(signal)),
    enabled: source === "connected",
  });
  const empty = source === "connected" && !inventory.isError && inventory.data?.length === 0;
  const retryInventory = source === "connected" && inventory.isError;
  const [pasted, setPasted] = useState("");
  const [sourceNote, setSourceNote] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [returned, setReturned] = useState<ReadonlySet<string>>(() => new Set());
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  useEffect(() => () => mutation.current?.abort(), []);

  function refuse(failure?: ApiError) {
    onAuthFailure(failure);
    onClose();
  }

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
    if (!isValidText(system, TITLE_MAX) || system.includes("\n")) next.system = "Enter a review name on one line.";
    if (source === "connected" && !selected.length) next.accounts = "Choose at least one system.";
    if (source === "connected" && selected.some((id) => !inventory.data?.includes(id))) {
      setProviders(selected.filter((id) => inventory.data?.includes(id)));
      setFailed([]);
      next.accounts = "A connection changed. Confirm the systems to include.";
    }
    if (source === "csv") {
      if (!file || file.size === 0) next.accounts = "Choose a CSV file with at least one account.";
      else if (file.size > 240_000) next.accounts = "Choose a CSV file smaller than 240 KB.";
    }
    if (source === "pasted_list") {
      const tooLong = longPastedRow(parsed);
      if (parsed.repeated) next.accounts = `${parsed.repeated} is listed more than once.`;
      else if (parsed.accounts.length === 0) next.accounts = "Paste at least one account.";
      else if (tooLong) next.accounts = tooLong;
      if (!isValidText(note, TEXT_MAX) || note.includes("\n")) next.sourceNote = "Say where the list came from.";
    }
    if (!returned.has(reviewer)) next.reviewer = "Choose a reviewer.";
    if (!isControlDate(dueOn)) next.dueOn = "Enter a valid UTC due date.";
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
        toast.done("Access review started.");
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
          setError(`Could not read ${unavailable.map(systemLabel).join(", ")}. Check the connection and permissions, then retry. No review was started.`);
        } else if (code === "collection_paused") {
          setError("Collection is paused. Ask an administrator to confirm the installation or import a CSV.");
        } else if (code === "access_review_reviewer_not_eligible") {
          setProblems({ reviewer: "Choose an active member of your team." });
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError("A review was already started with these details changed. Check them and start again.");
        } else if (source === "csv" && failure instanceof ApiError && [400, 413].includes(failure.status)) {
          setProblems({ accounts: "Check the header, file size and account rows. Each account must be unique." });
        } else if (failure instanceof ApiError && failure.status === 400) {
          setError("Check the system, the accounts and the due date, then start again.");
        } else {
          setError("Could not start the review. Try again.");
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
      title="Start access review"
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={() => {
        if (retryInventory) void inventory.refetch();
        else if (empty) selectSource("csv");
        else submit();
      }}
      isSubmitDisabled={source === "connected" && inventory.isPending}
      submitLabel={retryInventory ? "Retry" : empty ? "Import accounts" : failed.length ? "Retry" : "Start review"}
      secondaryActions={failed.length > 0 && remaining.length > 0 ? (
        <Button label={`Start with ${remaining.length} ${remaining.length === 1 ? "system" : "systems"}`}
          variant="secondary" isDisabled={busy} onClick={() => submit(remaining)} />
      ) : undefined}
      isSubmitting={busy}
      isDirty={Boolean(systemName || pasted || sourceNote || reviewer || dueOn || source !== "connected" || providers.length || file)}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <TextInput
        label="Review name"
        placeholder="Quarterly access review"
        value={systemName}
        onChange={setSystemName}
        status={status("system")}
        isDisabled={busy}
      />
      <SegmentedControl
        label="Account source" layout="fill" isDisabled={busy}
        value={source === "pasted_list" ? "csv" : source} onChange={selectSource}
      >
        <SegmentedControlItem value="connected" label="Systems" />
        <SegmentedControlItem value="workspace_members" label="Members" />
        <SegmentedControlItem value="csv" label="Import" />
      </SegmentedControl>
      {source === "workspace_members" && (
        <Text color="secondary">Include everyone who can sign in to this workspace.</Text>
      )}
      {empty || retryInventory ? (
        <Card padding={4}>
          <VStack gap={3}>
            <HStack gap={3} vAlign="center">
              {systems.map(([id, name]) => (
                <span title={name} key={id}><Mark kind="connector" id={id} size="lg" inline>{null}</Mark></span>
              ))}
            </HStack>
            <VStack gap={1}>
              <Text weight="medium">{retryInventory ? "Could not load systems" : "No systems connected"}</Text>
              <Text color="secondary">
                {retryInventory ? "Try again or import an account list." : "Connect Google Workspace, Okta, Microsoft Entra ID, GitHub or AWS to capture access when the review starts."}
              </Text>
            </VStack>
            {empty && !isRoleRestricted(access, "connectors") && (
              <Link href={workspaceHref("connectors")} hasUnderline>Set up a connector</Link>
            )}
          </VStack>
        </Card>
      ) : source === "connected" && (
        <CheckboxList
          label="Connected systems" hasDividers value={providers} isDisabled={busy}
          description="Choose one or more systems. Access is captured when the review starts."
          status={status("accounts")}
          onChange={(ids) => { setProviders(ids); setFailed([]); setError(""); setProblems({}); }}
        >
          {systems.filter(([id]) => inventory.isPending || inventory.data?.includes(id)).map(([id, name]) => (
            <CheckboxListItem key={id} value={id} aria-label={name} isLoading={inventory.isPending}
              label={<Mark kind="connector" id={id} inline>{name}</Mark>}
              description={failed.includes(id) ? "Could not read accounts" : undefined} />
          ))}
        </CheckboxList>
      )}
      {(source === "csv" || source === "pasted_list") && (
        <SegmentedControl label="Import method" size="sm" value={source} onChange={selectSource} isDisabled={busy}>
          <SegmentedControlItem value="csv" label="Upload CSV" />
          <SegmentedControlItem value="pasted_list" label="Paste list" />
        </SegmentedControl>
      )}
      {source === "csv" && (
        <FileInput
          label="Account list" accept=".csv,text/csv" value={file} isDisabled={busy}
          description="Use account as the first column. Add displayName and role if available."
          status={status("accounts")}
          onChange={(next) => { setFile(Array.isArray(next) ? next[0] ?? null : next); setProblems({}); }}
        />
      )}
      {source === "pasted_list" && (
        <>
          <TextArea
            label="Accounts list"
            description="One account per line: account, name, role. The name and role are optional."
            value={pasted}
            onChange={setPasted}
            status={status("accounts")}
            isDisabled={busy}
          />
          <TextInput
            label="Where the list came from"
            description="The export and when it was taken, so an auditor can trace it."
            value={sourceNote}
            onChange={setSourceNote}
            status={status("sourceNote")}
            isDisabled={busy}
          />
        </>
      )}
      <PersonPicker
        access={access}
        role="operator"
        label="Reviewer"
        description="Nobody can decide on their own account."
        value={reviewer}
        onChange={setReviewer}
        onReturnedIdsChange={setReturned}
        onAuthFailure={(failure) => refuse(failure)}
        status={status("reviewer")}
        isDisabled={busy}
      />
      <DateField label="Due date (UTC)" value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
    </FormDrawer>
  );
}
