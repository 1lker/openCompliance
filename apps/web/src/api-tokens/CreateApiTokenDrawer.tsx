import { translate } from "../i18n/activity-tokens";
import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { SearchableItem } from "@astryxdesign/core/Typeahead";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { customListsKey, readCustomLists } from "../custom-lists/transport";
import { listCustomRules } from "../custom-rules/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { sessionScopeKey } from "../shared/access";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem, type FieldProblems } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { formatDate } from "../i18n/incidents-actions-registers";
import { PageFailure } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { describedItem } from "../ui/pickers/SearchPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { meets, reachesSection } from "../workspace-session/capabilities";
import {
  apiTokenScopes, listUploadControls, listUploadEvidenceRequests, searchUploadControls, searchUploadEvidenceRequests,
  type ApiTokenControl, type ApiTokenEvidenceRequest, type ApiTokenScope, type ExpiryChoice, type NewApiToken,
} from "./transport";
import { noUploadTargetToChoose, UploadTargetChoices, useUploadTargets, withoutGoneTargets } from "./UploadTargetChoices";

type Field = "name" | "scopes" | "customRules" | "customLists" | "uploadTargets" | "expiresOn";

/** The scopes this form grants: an AI assistant token is made by each member for themselves, in AI assistants. */
const scopeKeys = (Object.keys(apiTokenScopes) as ApiTokenScope[]).filter((scope) => scope !== "ai_assistant" && scope !== "scim");

/** What the form opens with when the "Create API token" link of a custom rule or a list opened it: the scope and that one. */
export type CreateApiTokenPreset = { scope: "push_results"; rule?: string } | { scope: "push_records"; list?: string };

/** A request names the request by its prompt; its control's title is the line under it. */
const requestItem = (request: ApiTokenEvidenceRequest): SearchableItem =>
  describedItem(request.id, request.prompt.trim() || request.controlTitle, request.controlTitle);
const controlItem = (control: ApiTokenControl): SearchableItem => ({ id: control.id, label: control.title });
const ids = (items: SearchableItem[]) => items.map(({ id }) => id);

function nameProblem(name: string): FieldProblem<Field> | null {
  const trimmed = name.trim();
  return !trimmed || [...trimmed].length > TITLE_MAX || /\p{Cc}/u.test(trimmed)
    ? { field: "name", message: translate("nameLimit", { limit: formatCount(TITLE_MAX) }) }
    : null;
}

function expiryRange(expiry: ExpiryChoice): FieldProblem<Field> {
  return {
    field: "expiresOn",
    message: translate("expiryRange", { start: formatDate(expiry.earliestExpiresOn), end: formatDate(expiry.latestExpiresOn) }),
  };
}

/** `rejected`: the field holds typed text it refused, so the date behind it is not the one shown. */
function expiryProblem(expiresOn: string | undefined, rejected: boolean, expiry: ExpiryChoice): FieldProblem<Field> | null {
  return rejected || !expiresOn || expiresOn < expiry.earliestExpiresOn || expiresOn > expiry.latestExpiresOn
    ? expiryRange(expiry)
    : null;
}

/** Every field a submit finds wrong, at once, so the form says all of them together. */
function allProblems(found: Array<FieldProblem<Field> | null>): FieldProblems<Field> {
  const problems: FieldProblems<Field> = {};
  for (const problem of found) if (problem && !problems[problem.field]) problems[problem.field] = problem.message;
  return problems;
}

/** DESIGN.md pattern 2: the form that creates an API token. Its value is shown once, after it is created. */
export default function CreateApiTokenDrawer({ service = false, access, expiry, requestsPerMinute, busy, error, preset, onClose, onSubmit,
  onAccessChange }: {
  service?: boolean;
  access: WorkspaceAccess;
  expiry: ExpiryChoice;
  /** How many requests a minute each token may make. */
  requestsPerMinute: number;
  busy: boolean;
  /** The answer to the last submit: under the expiry field when it belongs there, else at the top. */
  error: { message: string; field?: "expiresOn" } | undefined;
  /** Opened from a custom rule's link: the push scope is chosen, and the rule once the rules load. */
  preset?: CreateApiTokenPreset;
  onClose: () => void;
  onSubmit: (input: NewApiToken) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("activity-tokens");
  const [name, setName] = useState("");
  const [initialScopes] = useState<ApiTokenScope[]>(() => (!service && preset ? [preset.scope] : []));
  const [scopes, setScopes] = useState<ApiTokenScope[]>(initialScopes);
  // The rules the form opened with: the linked rule once the rules load, so choosing it is not a change to discard.
  const [initialRules, setInitialRules] = useState<string[]>([]);
  const [customRules, setCustomRules] = useState<string[]>([]);
  const [evidenceRequests, setEvidenceRequests] = useState<SearchableItem[]>([]);
  const [controls, setControls] = useState<SearchableItem[]>([]);
  // The list a link named is chosen from the start; its box shows it once the lists are read.
  const [initialLists] = useState<string[]>(() => (!service && preset?.scope === "push_records" && preset.list ? [preset.list] : []));
  const [customLists, setCustomLists] = useState<string[]>(initialLists);
  const pushes = scopes.includes("push_results");
  const sends = scopes.includes("push_records");
  const canUploadRequests = reachesSection(access, "uploadTokenEvidenceRequests");
  const canUploadControls = reachesSection(access, "uploadTokenControls");
  const canUploadEvidence = canUploadRequests || canUploadControls;
  const availableScopes = scopeKeys.filter((scope) => {
    if (scope === "embed_sign_in") return meets(access, "workspace_administration:workspace");
    if (scope === "rotate_token") return service;
    if (scope === "upload_evidence") return canUploadEvidence;
    if (scope === "create_evidence") return canUploadControls;
    if (scope === "write_controls" && !meets(access, "contribution:own_controls")) return false;
    if (scope === "write_tasks" && !meets(access, "contribution:assigned_work")) return false;
    if (scope === "manage_frameworks" || scope.startsWith("write_") || scope === "export_audit_handoff" || scope === "record_changes" || scope === "push_records" || scope === "read_code_check_settings" || scope === "push_code_check_results") return meets(access, "program_management:workspace");
    return true;
  });
  const canSend = availableScopes.includes("push_records");
  const lists = useQuery({
    queryKey: customListsKey(access),
    queryFn: ({ signal }) => readCustomLists(access, withRequestTimeout(signal)),
    enabled: canSend,
  });
  // Without a list the scope cannot be met, so it cannot be chosen.
  const noLists = lists.data?.length === 0;
  const listChoices = lists.data ?? [];
  const chosenLists = customLists.filter((id) => listChoices.some((list) => list.id === id));
  const uploads = canUploadEvidence && scopes.includes("upload_evidence");
  // The rules are read as soon as the push scope can be chosen, so a workspace with none says so beside that scope.
  const canPush = availableScopes.includes("push_results");
  const rulesKey = ["custom-rules", ...sessionScopeKey(access)];
  // Out of scope (the session changed under the read, or the rules are not this member's to read): the rules read
  // before are withdrawn, and none is read again.
  const { withdrawn: rulesOutOfScope, readByHand: readRulesByHand } = useScopeWithdrawal({
    queryKey: rulesKey,
    onWithdraw: (failure) => {
      setCustomRules([]);
      if (failure instanceof ControlScopeError) onAccessChange();
    },
  });
  const rules = useInfiniteQuery({
    queryKey: rulesKey,
    queryFn: ({ pageParam, signal }) => listCustomRules(access, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextAfter,
    enabled: (pushes || canPush) && !rulesOutOfScope,
  });
  const ruleChoices = rulesOutOfScope ? [] : rules.data?.pages.flatMap((page) => page.rules) ?? [];
  // Every rule is read and there is none: the push scope cannot be met, so it cannot be chosen.
  const noRulesDefined = !rulesOutOfScope && Boolean(rules.data) && !rules.hasNextPage && ruleChoices.length === 0;
  useEffect(() => {
    if (noRulesDefined) setScopes((current) => (current.includes("push_results") ? current.filter((scope) => scope !== "push_results") : current));
  }, [noRulesDefined]);
  // The preset scope that could not be offered is no change of the person's.
  const offeredScopes = noRulesDefined ? initialScopes.filter((scope) => scope !== "push_results") : initialScopes;
  // The linked rule is chosen once, when it is among the rules read. Until then the next page is read on its own, so a
  // rule past the first page is chosen too; an unknown rule leaves the choice to the person.
  const linkedRule = useRef(preset?.scope === "push_results" ? preset.rule : undefined);
  const { hasNextPage, isFetching, isFetchNextPageError, fetchNextPage } = rules;
  useEffect(() => {
    const rule = linkedRule.current;
    if (!rule) return;
    if (ruleChoices.some((choice) => choice.id === rule)) {
      linkedRule.current = undefined;
      setInitialRules([rule]);
      setCustomRules((current) => (current.includes(rule) ? current : [...current, rule]));
    } else if (pushes && !rulesOutOfScope && hasNextPage && !isFetching && !isFetchNextPageError) {
      readRulesByHand(fetchNextPage);
    }
  }, [ruleChoices, pushes, rulesOutOfScope, hasNextPage, isFetching, isFetchNextPageError, fetchNextPage, readRulesByHand]);
  // A token that pushes results names the rules it reports for: with none to choose, the scopes say why on submit.
  const noRuleToChoose = !pushes || ruleChoices.length > 0 ? undefined
    : rulesOutOfScope ? t("tokenRulesUnavailable")
    : rules.isPending ? t("waitRules")
      : !rules.data ? t("retryRules")
        : t("pushRuleRequired");
  const requestTargets = useUploadTargets({
    name: "evidence-requests", access, enabled: uploads && canUploadRequests, read: listUploadEvidenceRequests,
    onWithdrawn: () => setEvidenceRequests([]), onAccessChange,
  });
  const controlTargets = useUploadTargets({
    name: "controls", access, enabled: uploads && canUploadControls, read: listUploadControls,
    onWithdrawn: () => setControls([]), onAccessChange,
  });
  // Drop any chosen target a settled refetch shows is gone, so it is neither sent nor treated as unsaved input.
  const requestsReadAll = !requestTargets.query.hasNextPage;
  useEffect(() => {
    if (!requestTargets.query.data || requestTargets.query.isError || requestTargets.outOfScope) return;
    setEvidenceRequests((current) => withoutGoneTargets(current, requestTargets.choices, requestsReadAll));
  }, [requestTargets.choices, requestTargets.outOfScope, requestTargets.query.data, requestTargets.query.isError, requestsReadAll]);
  const controlsReadAll = !controlTargets.query.hasNextPage;
  useEffect(() => {
    if (!controlTargets.query.data || controlTargets.query.isError || controlTargets.outOfScope) return;
    setControls((current) => withoutGoneTargets(current, controlTargets.choices, controlsReadAll));
  }, [controlTargets.choices, controlTargets.outOfScope, controlTargets.query.data, controlTargets.query.isError, controlsReadAll]);
  // A token that uploads evidence names the requests and controls it uploads to: with none to choose, the scopes say why.
  const activeUploadLists = [
    ...(canUploadRequests ? [requestTargets] : []),
    ...(canUploadControls ? [controlTargets] : []),
  ];
  const noUploadTarget = uploads ? noUploadTargetToChoose(activeUploadLists) : undefined;
  const [expiresOn, setExpiresOn] = useState<ISODateString | undefined>(expiry.defaultExpiresOn as ISODateString);
  // Text the date field holds and rejects never reaches onChange: the date above is then not what the field shows.
  const [dateRejected, setDateRejected] = useState(false);
  const [problems, setProblems] = useState<FieldProblems<Field>>({});
  const clearProblem = (field: Field) => setProblems((current) => {
    if (!current[field]) return current;
    const next = { ...current };
    delete next[field];
    return next;
  });
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const [fieldError, setFieldError] = useState<FieldProblem<Field> | null>(null);
  useEffect(() => setFieldError(error?.field ? { field: error.field, message: error.message } : null), [error]);
  const serverError = useServerError(error && !error.field ? error.message : "", problems);
  const shown: FieldProblems<Field> = { ...(fieldError ? { [fieldError.field]: fieldError.message } : {}), ...problems };

  function submit() {
    if (busy) return;
    const next = allProblems([
      nameProblem(name),
      scopes.length ? null : { field: "scopes", message: t("chooseAtLeastOneScope") },
      // A chosen scope whose requirement cannot be met yet says so beside the scopes, and focus moves there.
      noRuleToChoose ? { field: "scopes", message: noRuleToChoose } : null,
      noUploadTarget ? { field: "scopes", message: noUploadTarget } : null,
      // A list with choices and none chosen says so beside the list.
      !pushes || customRules.length || !ruleChoices.length ? null : { field: "customRules", message: t("chooseRule") },
      !sends || chosenLists.length ? null : lists.data?.length
        ? { field: "customLists", message: t("chooseList") }
        : { field: "scopes", message: t(noLists ? "addListFirst" : "waitLists") },
      !uploads || evidenceRequests.length || controls.length || noUploadTarget ? null
        : { field: "uploadTargets", message: t("chooseUploadTarget") },
      expiryProblem(expiresOn, dateRejected, expiry),
    ]);
    setProblems(next);
    if (Object.keys(next).length || !expiresOn) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    onSubmit({
      ...(service ? { serviceAccount: true } : {}), name: name.trim(), scopes, ...(pushes ? { customRules } : {}),
      ...(sends ? { customLists: chosenLists } : {}),
      ...(uploads ? { evidenceRequests: ids(evidenceRequests), controls: ids(controls) } : {}), expiresOn,
    });
  }

  return (
    <FormDrawer cancelLabel={t("cancel")} title={t(service ? "createService" : "createAPIToken")} size="wide"
      onClose={onClose} onSubmit={submit} submitLabel={t(service ? "createService" : "createAPIToken")} isSubmitting={busy}
      isDirty={Boolean(name.trim()) || scopes.join() !== offeredScopes.join() || customRules.join() !== initialRules.join()
        || customLists.join() !== initialLists.join()
        || evidenceRequests.length > 0 || controls.length > 0
        || expiresOn !== expiry.defaultExpiresOn || dateRejected}
      error={serverError.shown || undefined} onFormChange={serverError.edited} formRef={form}>
      <FormSection title={t("basics")} description={t("shownOnce")}>
      <TextInput label={t("name")} value={name} isDisabled={busy} hasAutoFocus
        labelTooltip={t(service ? "serviceNameHint" : "nameHint")}
        onChange={(value) => { setName(value); clearProblem("name"); }}
        onBlur={() => {
          const found = name.trim() ? nameProblem(name) : null;
          if (found) setProblems((current) => (current.name ? current : { ...current, name: found.message }));
        }}
        status={fieldStatus(shown, "name")} />
      <DateField label={t("expiresOnUTC")} value={expiresOn} isDisabled={busy}
        min={expiry.earliestExpiresOn as ISODateString} max={expiry.latestExpiresOn as ISODateString}
        labelTooltip={t("expiryHint", { end: formatDate(expiry.latestExpiresOn) })}
        onChange={(value) => { setExpiresOn(value); setFieldError(null); clearProblem("expiresOn"); }}
        onEntryErrorChange={(entry) => {
          setDateRejected(entry !== null);
          if (entry === null) clearProblem("expiresOn");
        }}
        status={fieldStatus(shown, "expiresOn") ?? (dateRejected ? fieldStatus(expiryRange(expiry), "expiresOn") : undefined)} />
      </FormSection>
      <FormSection title={t("access")}>
      <CheckboxList label={t("scopes")} description={t("serviceLimit", { limit: formatCount(requestsPerMinute) })}
        value={scopes} isDisabled={busy} status={fieldStatus(shown, "scopes")}
        onChange={(next) => {
          setScopes(availableScopes.filter((scope) => next.includes(scope)));
          setProblems(({ name: nameMessage, expiresOn: expiryMessage }) => ({
            ...(nameMessage ? { name: nameMessage } : {}), ...(expiryMessage ? { expiresOn: expiryMessage } : {}),
          }));
        }}>
        {availableScopes.map((scope) => ((scope === "push_results" && noRulesDefined) || (scope === "push_records" && noLists) ? (
          // With no custom rule or list the scope cannot be met: it is unavailable and says where to add one. No link
          // goes here: a disabled item takes no pointer events.
          <CheckboxListItem key={scope} value={scope} label={apiTokenScopes[scope].label} isDisabled
            description={<>{t(scope === "push_records" ? "addListFirst" : "defineRuleHint")}</>} />
        ) : (
          // A node, not a string: the list item cuts a string description to one line.
          <CheckboxListItem key={scope} value={scope} label={apiTokenScopes[scope].label}
            description={apiTokenScopes[scope].description && <>{apiTokenScopes[scope].description}</>} />
        )))}
      </CheckboxList>
      {pushes && (rulesOutOfScope ? (
        <PageFailure
          kind="denied"
          announcement="status"
          title={t("rulesUnavailable")}
          description={t("reloadHint")}
        />
      ) : rules.isPending ? (
        <RegionSkeleton label={t("loadingCustomRules")} rows={3} />
      ) : !rules.data ? (
        <PageFailure
          kind="load"
          title={t("ruleLoadError")}
          onRetry={() => readRulesByHand(rules.refetch)}
        />
      ) : !ruleChoices.length ? (
        <EmptyState isCompact headingLevel={3} title={t("noCustomRulesYet")}
          description={t("defineRuleHint")} />
      ) : (
        <>
          <CheckboxList label={t("customRules")} description={t("rulesHint")}
            value={customRules} isDisabled={busy} status={fieldStatus(shown, "customRules")}
            onChange={(next) => { setCustomRules(next); clearProblem("customRules"); }}>
            {ruleChoices.map((rule) => (
              <CheckboxListItem key={rule.id} value={rule.id} label={rule.title} description={<>{rule.id}</>} />
            ))}
          </CheckboxList>
          {rules.isFetchNextPageError && (
            <PageFailure
              kind="load"
              title={t("rulesPageError")}
              isRetrying={rules.isFetchingNextPage}
              onRetry={() => readRulesByHand(rules.fetchNextPage)}
            />
          )}
          {rules.hasNextPage && !rules.isFetchNextPageError && (
            <Button label={t("loadMoreCustomRules")} variant="ghost" isLoading={rules.isFetchingNextPage}
              onClick={() => readRulesByHand(rules.fetchNextPage)} />
          )}
        </>
      ))}
      {sends && (lists.data ? listChoices.length > 0 && (
        <CheckboxList label={t("ownLists")} value={chosenLists} isDisabled={busy} status={fieldStatus(shown, "customLists")}
          onChange={(next) => { setCustomLists(next); clearProblem("customLists"); }}>
          {listChoices.map((list) => <CheckboxListItem key={list.id} value={list.id} label={list.name} />)}
        </CheckboxList>
      ) : lists.isError && !lists.isFetching ? (
        <PageFailure kind="load" title={t("listsLoadError")} onRetry={() => void lists.refetch()} />
      ) : <RegionSkeleton label={t("loadingLists")} rows={2} />)}
      {/* A picker's change, such as a removed choice, fires no change on the form: it is an edit of its own. */}
      {uploads && (
        <>
          {canUploadRequests && (
            <UploadTargetChoices<ApiTokenEvidenceRequest> access={access} label={t("evidenceRequests")} subject={t("evidenceRequestsLower")}
              targets={requestTargets} search={searchUploadEvidenceRequests} toItem={requestItem}
              words={{
                placeholder: t("searchEvidenceRequests"),
                emptyList: t("noAssignedRequests"),
                noMatch: t("noRequestMatches"),
                moreMatch: t("narrowRequests"),
                moreOnOpen: t("moreRequests"),
                loadFailed: t("requestsLoadError"),
              }}
              description={t(service ? "persistentGrant" : "requestsHint")}
              emptyTitle={t("noWaitingRequests")}
              emptyDescription={t("requestEvidenceHint")}
              value={evidenceRequests} isDisabled={busy}
              status={requestTargets.choices.length ? fieldStatus(shown, "uploadTargets") : undefined}
              onChange={(next) => { setEvidenceRequests(next); clearProblem("uploadTargets"); serverError.edited(); }}
              onAccessChange={onAccessChange} />
          )}
          {canUploadControls && (
            <UploadTargetChoices<ApiTokenControl> access={access} label={t("controls")} subject={t("controlsLower")} targets={controlTargets}
              search={searchUploadControls} toItem={controlItem}
              words={{
                placeholder: t("searchControls"),
                emptyList: t("createControlFirst"),
                noMatch: t("noControlMatches"),
                moreMatch: t("narrowControls"),
                moreOnOpen: t("moreControls"),
                loadFailed: t("couldNotLoadControls"),
              }}
              description={t("controlsHint")}
              everyTarget={{
                add: t("addEveryControl"),
                chosen: (count) => t("controlsChosen", { count }),
                chosenOf: (count, total) => t("controlsChosenOf", { count, total }),
                failed: t("everyControlFailed"),
              }}
              emptyTitle={t("noControlsYet")}
              emptyDescription={t("createControlHint")}
              value={controls} isDisabled={busy}
              status={canUploadRequests && requestTargets.choices.length ? undefined : fieldStatus(shown, "uploadTargets")}
              onChange={(next) => { setControls(next); clearProblem("uploadTargets"); serverError.edited(); }}
              onAccessChange={onAccessChange} />
          )}
        </>
      )}
      </FormSection>
    </FormDrawer>
  );
}
