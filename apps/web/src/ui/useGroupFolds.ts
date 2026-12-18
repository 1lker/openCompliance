import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";

type Choices = Readonly<Record<string, boolean>>;

function readChoices(key: string): Choices {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(key) ?? "{}");
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return Object.fromEntries(Object.entries(value).filter(([, open]) => typeof open === "boolean"));
    }
  } catch {
    // Storage can be blocked, or contain a damaged preference.
  }
  return {};
}

/** Only a member's toggle is durable. Revealing a linked row leaves the saved choice alone. */
export function useGroupFolds({ workspaceId, memberId }: WorkspaceAccess, list: string) {
  const key = `open-compliance.groups:${JSON.stringify([workspaceId, memberId, list])}`;
  const [state, setState] = useState(() => ({ key, choices: readChoices(key) }));
  if (state.key !== key) setState({ key, choices: readChoices(key) });

  const setOpen = useCallback((group: string, open: boolean) => {
    setState((current) => current.key === key ? { key, choices: { ...current.choices, [group]: open } } : current);
  }, [key]);

  const remember = useCallback((group: string, open: boolean) => {
    setOpen(group, open);
    try {
      localStorage.setItem(key, JSON.stringify({ ...readChoices(key), [group]: open }));
    } catch {
      // Keep the in-memory choice even when storage is full or disabled.
    }
  }, [key, setOpen]);

  return { choices: state.choices, remember, setOpen };
}
