import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listCustomRules } from "../custom-rules/transport";
import { sessionScopeKey } from "../data/queryClient";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { reachesSection } from "../workspace-session/capabilities";
import {
  API_TOKEN_NAME_MAX_CHARS, apiTokenScopes, listUploadControls, listUploadEvidenceRequests,
  type ApiTokenScope, type ExpiryChoice, type NewApiToken,
} from "./transport";
import { noUploadTargetToChoose, UploadTargetChoices, useUploadTargets } from "./UploadTargetChoices";

type Field = "name" | "scopes" | "customRules" | "uploadTargets" | "expiresOn";

const scopeKeys = Object.keys(apiTokenScopes) as ApiTokenScope[];
/** The scope a new token starts with, in the order `scopeKeys` keeps the chosen ones. */
const DEFAULT_SCOPES: ApiTokenScope[] = ["read_status"];
const LOADING_RULE_ROWS = ["first", "second", "third"] as const;

function nameProblem(name: string): FieldProblem<Field> | null {
  const trimmed = name.trim();
  return !trimmed || [...trimmed].length > API_TOKEN_NAME_MAX_CHARS || /\p{Cc}/u.test(trimmed)
    ? { field: "name", message: `Enter a name of up to ${API_TOKEN_NAME_MAX_CHARS} characters.` }
    : null;
}

function expiryRange(expiry: ExpiryChoice): FieldProblem<Field> {
  return {
    field: "expiresOn",
    message: `Choose a date from ${formatDate(expiry.earliestExpiresOn)} to ${formatDate(expiry.latestExpiresOn)}.`,
  };
}

/** `rejected`: the field holds typed text it refused, so the date behind it is not the one shown. */
function expiryProblem(expiresOn: string | undefined, rejected: boolean, expiry: ExpiryChoice): FieldProblem<Field> | null {
  return rejected || !expiresOn || expiresOn < expiry.earliestExpiresOn || expiresOn > expiry.latestExpiresOn
    ? expiryRange(expiry)
    : null;
}

/** DESIGN.md pattern 2: the form that creates an API token. Its value is shown once, after it is created. */
export default function CreateApiTokenDrawer({ access, expiry, busy, error, onClose, onSubmit, onAccessChange }: {
  access: WorkspaceAccess;
  expiry: ExpiryChoice;
  busy: boolean;
  /** The answer to the last submit: under the expiry field when it belongs there, else at the top. */
  error: { message: string; field?: "expiresOn" } | undefined;
  onClose: () => void;
  onSubmit: (input: NewApiToken) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiTokenScope[]>(DEFAULT_SCOPES);
  const [customRules, setCustomRules] = useState<string[]>([]);
  const [evidenceRequests, setEvidenceRequests] = useState<string[]>([]);
  const [controls, setControls] = useState<string[]>([]);
  const pushes = scopes.includes("push_results");
  const canUploadRequests = reachesSection(access, "uploadTokenEvidenceRequests");
  const canUploadControls = reachesSection(access, "uploadTokenControls");
  const canUploadEvidence = canUploadRequests || canUploadControls;
  const availableScopes = scopeKeys.filter((scope) => scope !== "upload_evidence" || canUploadEvidence);
  const uploads = canUploadEvidence && scopes.includes("upload_evidence");
  const queryClient = useQueryClient();
  const rulesKey = ["custom-rules", ...sessionScopeKey(access)];
  // Out of scope (the session changed under the read, or the rules are not this member's to read): the rules read
  // before are withdrawn, and none is read again.
  const [rulesUnavailable, setRulesUnavailable] = useState(false);
  const rules = useInfiniteQuery({
    queryKey: rulesKey,
    queryFn: ({ pageParam, signal }) => listCustomRules(access, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextAfter,
    enabled: pushes && !rulesUnavailable,
  });
  const rulesFailure = rules.error;
  const rulesOutOfScope = rulesUnavailable || (rulesFailure !== null && isScopeFailure(rulesFailure));
  useLayoutEffect(() => {
    if (rulesUnavailable || !rulesFailure || !isScopeFailure(rulesFailure)) return;
    setRulesUnavailable(true);
    setCustomRules([]);
    void queryClient.cancelQueries({ queryKey: rulesKey, exact: true });
    queryClient.removeQueries({ queryKey: rulesKey, exact: true });
    if (rulesFailure instanceof ControlScopeError) onAccessChange();
    // rulesKey is derived from access, which this drawer's lifetime does not change.
  }, [rulesFailure, rulesUnavailable]);
  const ruleChoices = rulesOutOfScope ? [] : rules.data?.pages.flatMap((page) => page.rules) ?? [];
  // A token that pushes results names the rules it reports for: with none to choose, the footer says why it cannot be created.
  const noRuleToChoose = !pushes || ruleChoices.length > 0 ? undefined
    : rulesOutOfScope ? "The custom rules cannot be read for this token."
    : rules.isPending ? "Wait for the custom rules to load."
      : !rules.data ? "Retry loading the custom rules to choose one."
        : "A token that pushes results needs at least one custom rule.";
  const requestTargets = useUploadTargets({
    name: "evidence-requests", access, enabled: uploads && canUploadRequests, read: listUploadEvidenceRequests,
    onWithdrawn: () => setEvidenceRequests([]), onAccessChange,
  });
  const controlTargets = useUploadTargets({
    name: "controls", access, enabled: uploads && canUploadControls, read: listUploadControls,
    onWithdrawn: () => setControls([]), onAccessChange,
  });
  // Drop any chosen target that vanished on a settled refetch so it is neither sent nor treated as unsaved input.
  useEffect(() => {
    if (!requestTargets.query.data || requestTargets.query.isError || requestTargets.outOfScope) return;
    const visible = new Set(requestTargets.choices.map((request) => request.id));
    setEvidenceRequests((current) => {
      const kept = current.filter((id) => visible.has(id));
      return kept.length === current.length ? current : kept;
    });
  }, [requestTargets.choices, requestTargets.outOfScope, requestTargets.query.data, requestTargets.query.isError]);
  useEffect(() => {
    if (!controlTargets.query.data || controlTargets.query.isError || controlTargets.outOfScope) return;
    const visible = new Set(controlTargets.choices.map((control) => control.id));
    setControls((current) => {
      const kept = current.filter((id) => visible.has(id));
      return kept.length === current.length ? current : kept;
    });
  }, [controlTargets.choices, controlTargets.outOfScope, controlTargets.query.data, controlTargets.query.isError]);
  // A token that uploads evidence names the requests and controls it uploads to: with none to choose, the footer says why.
  const activeUploadLists = [
    ...(canUploadRequests ? [requestTargets] : []),
    ...(canUploadControls ? [controlTargets] : []),
  ];
  const noUploadTarget = uploads ? noUploadTargetToChoose(activeUploadLists) : undefined;
  const [expiresOn, setExpiresOn] = useState<ISODateString | undefined>(expiry.defaultExpiresOn as ISODateString);
  // Text the date field holds and rejects never reaches onChange: the date above is then not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const [fieldError, setFieldError] = useState<FieldProblem<Field> | null>(null);
  useEffect(() => setFieldError(error?.field ? { field: error.field, message: error.message } : null), [error]);
  const serverError = useServerError(error && !error.field ? error.message : "", problem);
  const shown = problem ?? fieldError;

  function submit() {
    if (busy) return;
    const next = nameProblem(name)
      ?? (scopes.length ? null : { field: "scopes" as const, message: "Choose at least one scope." })
      ?? (!pushes || customRules.length ? null : { field: "customRules" as const, message: "Choose at least one custom rule." })
      ?? (!uploads || evidenceRequests.length || controls.length ? null
        : { field: "uploadTargets" as const, message: "Choose at least one evidence request or control." })
      ?? expiryProblem(expiresOn, dateRejected, expiry);
    setProblem(next);
    if (next || !expiresOn) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    onSubmit({
      name: name.trim(), scopes, ...(pushes ? { customRules } : {}), ...(uploads ? { evidenceRequests, controls } : {}), expiresOn,
    });
  }

  return (
    <FormDrawer title="Create API token" subtitle="Its value is shown once, when it is created"
      onClose={onClose} onSubmit={submit} submitLabel="Create API token" isSubmitting={busy}
      isDirty={Boolean(name.trim()) || scopes.join() !== DEFAULT_SCOPES.join() || customRules.length > 0
        || evidenceRequests.length > 0 || controls.length > 0
        || expiresOn !== expiry.defaultExpiresOn || dateRejected}
      disabledReason={noRuleToChoose ?? noUploadTarget} error={serverError.shown || undefined} onFormChange={serverError.edited} formRef={form}>
      <TextInput label="Name" value={name} isDisabled={busy} width="100%" hasAutoFocus
        description="The script or tool that uses it. Activity records what the token does under this name."
        onChange={(value) => { setName(value); if (problem?.field === "name") setProblem(null); }}
        onBlur={() => { if (name.trim()) setProblem((current) => current ?? nameProblem(name)); }}
        status={fieldStatus(shown, "name")} />
      <CheckboxList label="Scopes" description="What the token may do. It opens no other route and no screen of this app."
        value={scopes} isDisabled={busy} status={fieldStatus(shown, "scopes")}
        onChange={(next) => { setScopes(availableScopes.filter((scope) => next.includes(scope))); setProblem(null); }}>
        {availableScopes.map((scope) => (
          // A node, not a string: the list item cuts a string description to one line.
          <CheckboxListItem key={scope} value={scope} label={apiTokenScopes[scope].label}
            description={<>{apiTokenScopes[scope].description}</>} />
        ))}
      </CheckboxList>
      {pushes && (rulesOutOfScope ? (
        <Banner status="warning" role="status" title="The custom rules cannot be read."
          description="Reload the page to read them again." />
      ) : rules.isPending ? (
        <VStack gap={2} role="status" aria-label="Loading custom rules">
          {LOADING_RULE_ROWS.map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
        </VStack>
      ) : !rules.data ? (
        <Banner status="error" role="alert" title="Could not load the custom rules."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void rules.refetch()} />} />
      ) : !ruleChoices.length ? (
        <EmptyState isCompact headingLevel={3} title="No custom rules yet"
          description="Define a custom rule on Tests, then create a token that reports for it." />
      ) : (
        <>
          <CheckboxList label="Custom rules" description="The token reports results for these rules only."
            value={customRules} isDisabled={busy} status={fieldStatus(shown, "customRules")}
            onChange={(next) => { setCustomRules(next); if (problem?.field === "customRules") setProblem(null); }}>
            {ruleChoices.map((rule) => (
              <CheckboxListItem key={rule.id} value={rule.id} label={rule.title} description={<>{rule.id}</>} />
            ))}
          </CheckboxList>
          {rules.isFetchNextPageError && (
            <Banner status="error" role="alert" title="Could not load more custom rules."
              endContent={<Button label="Retry" variant="secondary" isLoading={rules.isFetchingNextPage}
                onClick={() => void rules.fetchNextPage()} />} />
          )}
          {rules.hasNextPage && !rules.isFetchNextPageError && (
            <Button label="Load more custom rules" variant="ghost" isLoading={rules.isFetchingNextPage}
              onClick={() => void rules.fetchNextPage()} />
          )}
        </>
      ))}
      {uploads && (
        <>
          {canUploadRequests && (
            <UploadTargetChoices label="Evidence requests" subject="evidence requests" targets={requestTargets}
              description="The token uploads files to the requests chosen here, and to no other request."
              emptyTitle="No evidence requests waiting"
              emptyDescription="Use Request evidence on a control, then create a token that uploads to it."
              loadMoreLabel="Load more evidence requests"
              choices={requestTargets.choices.map((request) => ({
                value: request.id, label: request.controlTitle, description: request.prompt,
              }))}
              value={evidenceRequests} isDisabled={busy}
              status={requestTargets.choices.length ? fieldStatus(shown, "uploadTargets") : undefined}
              onChange={(next) => { setEvidenceRequests(next); if (problem?.field === "uploadTargets") setProblem(null); }} />
          )}
          {canUploadControls && (
            <UploadTargetChoices label="Controls" subject="controls" targets={controlTargets}
              description="The token uploads files to the controls chosen here, and to no other control."
              emptyTitle="No controls yet"
              emptyDescription="Create a control on Controls, then create a token that uploads to it."
              loadMoreLabel="Load more controls"
              choices={controlTargets.choices.map((control) => ({ value: control.id, label: control.title }))}
              value={controls} isDisabled={busy}
              status={canUploadRequests && requestTargets.choices.length ? undefined : fieldStatus(shown, "uploadTargets")}
              onChange={(next) => { setControls(next); if (problem?.field === "uploadTargets") setProblem(null); }} />
          )}
        </>
      )}
      <DateField label="Expires on (UTC)" value={expiresOn} isDisabled={busy}
        min={expiry.earliestExpiresOn as ISODateString} max={expiry.latestExpiresOn as ISODateString}
        description={`The token stops working at the start of this day. ${formatDate(expiry.latestExpiresOn)} at the latest.`}
        onChange={(value) => { setExpiresOn(value); setFieldError(null); if (problem?.field === "expiresOn") setProblem(null); }}
        onEntryErrorChange={(entry) => {
          setDateRejected(entry !== null);
          if (entry === null && problem?.field === "expiresOn") setProblem(null);
        }}
        status={fieldStatus(shown, "expiresOn") ?? (dateRejected ? fieldStatus(expiryRange(expiry), "expiresOn") : undefined)} />
    </FormDrawer>
  );
}
