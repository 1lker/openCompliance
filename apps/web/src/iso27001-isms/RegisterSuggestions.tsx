import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { FoldedRows, InlineFacts, ListRow, Region, Rows } from "../ui/layout";
import { registerSuggestions, setSuggestionDismissed, suggestionsKey, type Kind, type Suggestion } from "./registerApi";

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
  const busy = (suggestion: Suggestion) => mutation.isPending && mutation.variables?.suggestion.source === suggestion.source;
  const row = (suggestion: Suggestion, action: "Dismiss" | "Restore") => (
    <ListRow
      key={suggestion.source}
      title={suggestion.title}
      activateHint="add to the register"
      onActivate={() => onAdd(suggestion)}
      meta={<InlineFacts items={[suggestion.vendor ? "From the vendor register" : "From the company profile"]} />}
      menu={(
        <Button variant="ghost" label={action + " " + suggestion.title} isLoading={busy(suggestion)}
          onClick={() => mutation.mutate({ suggestion, dismissed: action === "Dismiss" })}>
          {action}
        </Button>
      )}
    />
  );

  return (
    <Region level={3} title="Suggestions">
      {open.length > 0 && <Rows aria-label="Suggestions">{open.map(s => row(s, "Dismiss"))}</Rows>}
      {dismissed.length > 0 && (
        <FoldedRows label={dismissed.length + " dismissed"}>
          <Rows aria-label="Dismissed suggestions">{dismissed.map(s => row(s, "Restore"))}</Rows>
        </FoldedRows>
      )}
    </Region>
  );
}
