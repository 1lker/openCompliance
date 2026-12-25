import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { FoldedRows, InlineFacts } from "../ui/layout";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { registers, registerSuggestions, setSuggestionDismissed, suggestionsKey, type Kind, type Suggestion } from "./registerApi";

/** Suggestions shown before the rest is one press away. */
const VISIBLE = 5;

/** Registers that take suggestions: the company profile suggests issues and parties, the vendor register the rest. */
export const suggestingKinds: readonly Kind[] = ["context", "parties", "software", "continuity"];

type Change = { suggestion: Suggestion; dismissed: boolean };

export default function RegisterSuggestions({ access, kind, onAdd, onAccessChange }: {
  access: WorkspaceAccess;
  kind: Kind;
  onAdd: (suggestion: Suggestion) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const query = useQuery(registerSuggestions(access, kind));
  const client = useQueryClient();
  const toast = useActionToast();
  const mutation = useMutation({
    mutationFn: ({ suggestion, dismissed }: Change) =>
      setSuggestionDismissed(access, kind, suggestion.source, dismissed, new AbortController().signal),
    onSuccess: (_, { suggestion, dismissed }) => {
      client.setQueryData<Suggestion[]>(suggestionsKey(access, kind), list =>
        list?.map(item => item.source === suggestion.source ? { ...item, dismissed } : item));
      if (dismissed) {
        toast.done(t("suggestionDismissed"), { undo: () => mutation.mutate({ suggestion, dismissed: false }) });
      } else {
        toast.done(t("suggestionRestored"));
      }
    },
    onError: (error, change) => {
      if (isAuthError(error)) {
        onAccessChange(error as ApiError);
        return;
      }
      toast.failed(change.dismissed ? t("couldNotDismissTheSuggestion") : t("couldNotRestoreTheSuggestion"),
        { retry: () => mutation.mutate(change) });
    },
  });

  // Suggestions only help fill the register, so a list that cannot be read is left out rather than
  // adding a second failure banner beside the register's own.
  const suggestions = query.data ?? [];
  const open = suggestions.filter(s => !s.dismissed);
  const dismissed = suggestions.filter(s => s.dismissed);
  if (!open.length && !dismissed.length) return null;
  const labels = registers[kind];
  // One source per register is named once beside the heading; interested parties mix both, so each row names its own.
  const mixed = kind === "parties";
  const source = (suggestion: Suggestion) => suggestion.vendor ? t("fromTheVendorRegister") : t("fromTheCompanyProfile");
  const busy = (suggestion: Suggestion) => mutation.isPending && mutation.variables?.suggestion.source === suggestion.source;
  const row = (suggestion: Suggestion, action: "dismiss" | "restore") => (
    <ProofRow
      key={suggestion.source}
      tone="idle"
      title={suggestion.title}
      detail={<InlineFacts items={[mixed ? source(suggestion) : "", suggestion.details].filter(Boolean)} />}
      openHint={t("addToTheRegister")}
      onOpen={() => onAdd(suggestion)}
      menu={(
        <Button size="sm" variant="secondary" label={action === "dismiss" ? t("dismiss", { title: suggestion.title }) : t("restore", { title: suggestion.title })} isLoading={busy(suggestion)}
          onClick={() => mutation.mutate({ suggestion, dismissed: action === "dismiss" })}>
          {action === "dismiss" ? t("dismissAction") : t("restoreAction")}
        </Button>
      )}
    />
  );

  return (
    <>
      {open.length > 0 && (
        <DecisionGroup title={t("suggested", { plural: labels.plural })} count={open.length} preview={VISIBLE}
          note={mixed || !open[0] ? undefined : source(open[0])}>
          {open.map(s => row(s, "dismiss"))}
        </DecisionGroup>
      )}
      {dismissed.length > 0 && (
        <FoldedRows label={t("dismissed", { length: formatCount(dismissed.length) })}>
          <ProofList label={t("dismissedSuggestions")}>{dismissed.map(s => row(s, "restore"))}</ProofList>
        </FoldedRows>
      )}
    </>
  );
}
