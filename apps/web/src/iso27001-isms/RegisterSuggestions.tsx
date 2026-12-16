import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { FoldedRows, InlineFacts, ListRow, Region, Rows } from "../ui/layout";
import { registers, registerSuggestions, setSuggestionDismissed, suggestionsKey, type Kind, type Suggestion } from "./registerApi";

/** Suggestions shown before the rest fold behind "Show N more". */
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
        toast.done("Suggestion dismissed", { undo: () => mutation.mutate({ suggestion, dismissed: false }) });
      } else {
        toast.done("Suggestion restored");
      }
    },
    onError: (error, change) => {
      if (isAuthError(error)) {
        onAccessChange(error as ApiError);
        return;
      }
      toast.failed(change.dismissed ? "Could not dismiss the suggestion" : "Could not restore the suggestion",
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
  const source = (suggestion: Suggestion) => suggestion.vendor ? "From the vendor register" : "From the company profile";
  const busy = (suggestion: Suggestion) => mutation.isPending && mutation.variables?.suggestion.source === suggestion.source;
  const row = (suggestion: Suggestion, action: "Dismiss" | "Restore") => (
    <ListRow
      key={suggestion.source}
      title={suggestion.title}
      activateHint="add to the register"
      onActivate={() => onAdd(suggestion)}
      meta={<InlineFacts items={[mixed ? source(suggestion) : null, suggestion.details]} />}
      metaTitle={suggestion.details}
      menu={(
        <Button variant="ghost" label={action + " " + suggestion.title} isLoading={busy(suggestion)}
          onClick={() => mutation.mutate({ suggestion, dismissed: action === "Dismiss" })}>
          {action}
        </Button>
      )}
    />
  );
  const shown = open.slice(0, VISIBLE);
  const more = open.slice(VISIBLE);

  return (
    <Region level={3} title={"Suggested " + labels.plural} meta={mixed || !open[0] ? undefined : source(open[0])}>
      {shown.length > 0 && <Rows aria-label={"Suggested " + labels.plural}>{shown.map(s => row(s, "Dismiss"))}</Rows>}
      {more.length > 0 && (
        <FoldedRows label={"Show " + more.length + " more"}>
          <Rows aria-label={"More suggested " + labels.plural}>{more.map(s => row(s, "Dismiss"))}</Rows>
        </FoldedRows>
      )}
      {dismissed.length > 0 && (
        <FoldedRows label={dismissed.length + " dismissed"}>
          <Rows aria-label="Dismissed suggestions">{dismissed.map(s => row(s, "Restore"))}</Rows>
        </FoldedRows>
      )}
    </Region>
  );
}
