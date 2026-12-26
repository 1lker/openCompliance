import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useRef } from "react";
import { restoreTriggerFocus } from "../shared/formFocus";
import { TITLE_MAX } from "../shared/limits";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { useWorkspaceRoute } from "./workspaceRouteContext";

// Only a token's public hint may become part of a copied search URL.
function clean(value: string) {
  return value.replace(/(oct_[\da-f]{16})_[\da-f]*/gi, "$1").replace(/\0/g, "").slice(0, TITLE_MAX);
}

/** Search the rows already on screen, keeping the current page, tab and sibling filters. */
export function useListSearch(label: string, key = "q", placeholder = label) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const params = new URLSearchParams(search);
  const q = clean(params.get(key) ?? "").trim();
  const box = useDebouncedSearch(q, (value) => {
    if (value) params.set(key, value);
    else params.delete(key);
    onNavigateSearch(`?${params}`, { replace: true, settled: true });
  }, { discardOn: search, maxLength: TITLE_MAX });
  const field = useRef<HTMLInputElement>(null);
  const restoreFocus = useCallback(() => restoreTriggerFocus(field.current), []);
  const needle = q.toLowerCase();
  return {
    q,
    matches: (...fields: (string | null | undefined)[]) => !needle
      || fields.some((field) => field?.toLowerCase().includes(needle)),
    clear: () => box.onChange(""),
    /** Focuses the field when the control that had the focus is gone. */
    restoreFocus,
    input: (
      <TextInput
        ref={field}
        label={label}
        isLabelHidden
        placeholder={placeholder}
        htmlName={key}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={box.draft}
        onChange={(value) => box.onChange(clean(value))}
        onKeyDown={box.onKeyDown}
      />
    ),
  };
}
