import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { starterKeys } from "../starter-controls/queries";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";
import { RowWithAction, TightStack } from "../ui/layout";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBand } from "../ui/overlay/ResultCard";
import { RecordPicker, SelectionTray, usePickerSelection, type PickerRecord } from "../ui/pickers/RecordPicker";
import { MAP_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { frameworkGroup } from "./frameworkFamilies";
import { invalidatePackReads, suggestionsQuery } from "./queries";
import { decideSuggestions, type ControlSuggestion, type PackKey } from "./transport";

/** The most suggestions one request decides; the server refuses more. */
const DECISIONS_MAX = 300;

type Basis = ControlSuggestion["reason"]["basis"];
type Decision = { accept: boolean; chosen: ControlSuggestion[] };

const BASES: readonly { value: Basis; label: string }[] = [
  { value: "starter_control", get label() { return translate("suggestionStarterControl"); } },
  { value: "crosswalk", get label() { return translate("suggestionPublisherMapping"); } },
  { value: "shared_starter_controls", get label() { return translate("suggestionSimilarControls"); } },
];

/** Whether accepting `chosen` takes other suggestions for the same requirements off the list. */
function leavesOthersOut(suggestions: readonly ControlSuggestion[], chosen: readonly ControlSuggestion[]) {
  const requirements = new Set(chosen.map((item) => item.requirementIdentifier));
  return suggestions.some((item) => requirements.has(item.requirementIdentifier) && !chosen.includes(item));
}

function suggestionKey({ requirementIdentifier, controlId }: ControlSuggestion) {
  return `${requirementIdentifier}:${controlId}`;
}

/** What a suggestion rests on: where the control is mapped already, and the mapping that leads from there. */
function suggestionReason({ reason }: ControlSuggestion): string {
  const framework = reason.framework && reason.frameworkName
    && frameworkGroup(reason.framework, reason.frameworkName).name;
  const source = [framework, reason.identifiers?.join(", ")].filter(Boolean).join(" ");
  if (reason.basis === "crosswalk") return translate("suggestionByPublisher", { source, publisher: reason.publisher });
  if (reason.basis === "shared_starter_controls") {
    return translate("suggestionShared", {
      source, matching: formatInlineCount(reason.matching ?? 0), total: formatInlineCount(reason.total ?? 0),
    });
  }
  return translate("suggestionByStarter");
}

/** The suggestions of one active shipped framework, for a member who may map controls. */
export function useControlSuggestions(access: WorkspaceAccess, pack: PackKey, enabled = true) {
  return useQuery({
    ...suggestionsQuery(access, pack),
    enabled: enabled && pack.origin === "shipped" && meets(access, MAP_CONTROL_REQUIRES),
    retry: false,
    meta: { shellBackground: true },
  }).data;
}

function useDecideSuggestions(access: WorkspaceAccess, pack: PackKey, onDecided: () => void) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  // The same decision sent again after a lost answer keeps its request ID, so it is recorded once.
  const requests = useRef(new Map<string, string>());
  const requestKey = ({ accept, chosen }: Decision) => JSON.stringify([accept, ...chosen.map(suggestionKey).sort()]);
  return useMutation({
    mutationFn: (decision: Decision) => {
      const key = requestKey(decision);
      const requestId = requests.current.get(key) ?? createRequestId();
      requests.current.set(key, requestId);
      return decideSuggestions(access, pack, decision.accept, decision.chosen, requestId, withRequestTimeout());
    },
    onSuccess: (_, decision) => {
      requests.current.delete(requestKey(decision));
      const count = decision.chosen.length;
      toast.done(translate(decision.accept ? "suggestionsAccepted" : "suggestionsDismissed", { count, value: formatInlineCount(count) }));
      void invalidatePackReads(queryClient, access, pack);
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      onDecided();
    },
    onError: (failure) => {
      if (failure instanceof ApiError && failure.status === 409) void invalidatePackReads(queryClient, access, pack);
    },
  });
}

/** Why the last decision was not saved; the session's own path tells a refused one. */
function decisionError(failure: Error | null): string | undefined {
  if (!failure || isAuthError(failure)) return undefined;
  return failure instanceof ApiError && failure.status === 409
    ? translate("suggestionsChanged")
    : translate("couldNotSaveSuggestions");
}

function SuggestionsDrawer({ access, pack, name, suggestions, withoutSuggestion, isOpen, onClose, onDecided }: {
  access: WorkspaceAccess;
  pack: PackKey;
  name: string;
  suggestions: ControlSuggestion[];
  withoutSuggestion: number;
  isOpen: boolean;
  onClose: () => void;
  onDecided: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const [search, setSearch] = useState("");
  const [bases, setBases] = useState<string[]>([]);
  const { selectedIds, toggleOne, toggleMany, removeKey } = usePickerSelection();
  const decide = useDecideSuggestions(access, pack, () => { onClose(); onDecided(); });
  const byKey = useMemo(() => new Map(suggestions.map((item) => [suggestionKey(item), item])), [suggestions]);
  // A colleague's decision can take a chosen suggestion away while the drawer is open.
  const chosen = selectedIds.flatMap((key) => byKey.get(key) ?? []);
  const offeredBases = BASES.filter(({ value }) => suggestions.some(({ reason }) => reason.basis === value));
  const needle = search.trim().toLowerCase();
  const records: PickerRecord[] = suggestions
    .filter((item) => (bases.length === 0 || bases.includes(item.reason.basis))
      && `${item.requirementIdentifier} ${item.requirementTitle} ${item.controlTitle}`.toLowerCase().includes(needle))
    .map((item) => ({
      key: suggestionKey(item),
      title: `${item.requirementIdentifier} ${item.requirementTitle}`,
      kind: "",
      result: (
        <TightStack>
          <Text dir="auto">{item.controlTitle}</Text>
          <Text type="supporting" color="secondary">{suggestionReason(item)}</Text>
        </TightStack>
      ),
    }));
  const { showMissing, missingStatus } = useMissingInput(
    chosen.length === 0 ? ["suggestions", t("chooseASuggestion")] : null, isOpen);
  const submit = (accept: boolean) => {
    if (chosen.length > 0 && !decide.isPending) decide.mutate({ accept, chosen });
  };
  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("suggestedControls")}
      subtitle={name}
      size="wide"
      onClose={onClose}
      onSubmit={() => submit(true)}
      submitLabel={chosen.length > 0 ? t("acceptCount", { value: formatInlineCount(chosen.length) }) : t("accept")}
      isSubmitting={decide.isPending && decide.variables.accept}
      isSecondarySubmitting={decide.isPending && !decide.variables.accept}
      secondaryActions={(
        <Button label={t("dismiss")} variant="secondary" isDisabled={chosen.length === 0 || decide.isPending}
          onClick={() => submit(false)} />
      )}
      onMissing={showMissing}
      isDirty={chosen.length > 0}
      error={decisionError(decide.error)}
    >
      <RecordPicker
        label={t("suggestedControls")}
        columns={{ record: t("requirement"), result: t("control"), date: null }}
        compactFilters
        resultKind="prose"
        records={records}
        selectedKeys={new Set(chosen.map(suggestionKey))}
        count={chosen.length}
        limit={suggestions.length > DECISIONS_MAX ? DECISIONS_MAX : undefined}
        onToggle={toggleOne}
        onToggleAll={toggleMany}
        search={search}
        onSearch={setSearch}
        searchLabel={t("searchRequirementsOrControls")}
        filters={offeredBases.length > 1
          ? [{ label: t("suggestionBasedOn"), options: offeredBases, value: bases, onChange: setBases }]
          : []}
        loading={false}
        hasMore={false}
        loadingMore={false}
        onLoadMore={() => undefined}
        isDisabled={decide.isPending}
        emptyText={t("noSuggestionsLeft")}
        noMatchText={t("noSuggestionsMatch")}
      />
      <MissingNote status={missingStatus("suggestions")} />
      {withoutSuggestion > 0 && (
        <Text type="supporting" color="secondary">
          {t("requirementsWithoutSuggestion", { count: withoutSuggestion, value: formatInlineCount(withoutSuggestion) })}
        </Text>
      )}
      <FormDrawerFooterContent>
        <SelectionTray
          items={chosen.map((item) => ({
            key: suggestionKey(item),
            label: `${item.requirementIdentifier} · ${item.controlTitle}`,
            onRemove: () => removeKey(suggestionKey(item)),
          }))}
          count={chosen.length}
          note={[
            leavesOthersOut(suggestions, chosen) && t("acceptingRemovesOthers"),
            chosen.length > 0 && t("dismissedStayAway"),
          ].filter(Boolean).join(" ") || undefined}
          isDisabled={decide.isPending}
        />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}

/** How many requirements without a control have one suggested, with the way to review them. */
export function ControlSuggestionsNotice({ access, pack, name, found, otherAction, onDecided }: {
  access: WorkspaceAccess;
  pack: PackKey;
  /** The framework's name, under the drawer's title. */
  name: string;
  found: NonNullable<ReturnType<typeof useControlSuggestions>>;
  /** A quieter action the page offers for the same gap: before this one, and under it on a phone. */
  otherAction?: ReactNode;
  onDecided: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const narrow = useIsNarrow();
  const [open, setOpen] = useState(false);
  const count = new Set(found.suggestions.map((item) => item.requirementIdentifier)).size;
  const review = <Button label={t("reviewSuggestions")} variant="secondary" onClick={() => setOpen(true)} />;
  return (
    <>
      <RowWithAction
        summary={<Text>{t("requirementsWithSuggestion", { count, value: formatInlineCount(count) })}</Text>}
        action={<>{!narrow && otherAction}{review}{narrow && otherAction}</>}
      />
      <OverlayPresence value={open}>
        <SuggestionsDrawer access={access} pack={pack} name={name} suggestions={found.suggestions}
          withoutSuggestion={found.withoutSuggestion} isOpen onClose={() => setOpen(false)} onDecided={onDecided} />
      </OverlayPresence>
    </>
  );
}

/** The own controls suggested for one requirement without a control, each with what it rests on. */
export function RequirementSuggestions({ access, pack, identifier, found, onDecided }: {
  access: WorkspaceAccess;
  pack: PackKey;
  identifier: string;
  found: NonNullable<ReturnType<typeof useControlSuggestions>>;
  onDecided: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const toast = useActionToast();
  const decide = useDecideSuggestions(access, pack, onDecided);
  const accept = (item: ControlSuggestion) => decide.mutate({ accept: true, chosen: [item] }, {
    onError: (failure) => {
      const message = decisionError(failure);
      if (message) toast.failed(message);
    },
  });
  const suggestions = found.suggestions.filter((item) => item.requirementIdentifier === identifier);
  // Without an own control to compare, the band would only repeat that no control is mapped.
  if (suggestions.length === 0 && !found.compared) return null;
  return (
    <PeekBand title={t("suggestedControls")} headingId="framework-suggestions-heading">
      {suggestions.length === 0 ? <Text color="secondary">{t("noFurtherSuggestion")}</Text> : (
        <TightStack>
          {suggestions.length > 1 && <Text type="supporting" color="secondary">{t("acceptingRemovesOthers")}</Text>}
          <ProofList label={t("suggestedControls")}>
            {suggestions.map((item) => (
              <ProofRow key={item.controlId} tone="neutral" title={item.controlTitle} detail={suggestionReason(item)}
                action={{ label: t("accept"), isDisabled: decide.isPending, onClick: () => accept(item) }} />
            ))}
          </ProofList>
        </TightStack>
      )}
    </PeekBand>
  );
}
