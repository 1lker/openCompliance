import { ComplexSelector } from "@astryxdesign/core/ComplexSelector";
import { useRef, useState, type KeyboardEvent } from "react";
import type { WorkspaceAccess } from "../../api";
import type { AssignmentRole } from "../../assignment-members/transport";
import { ApiError } from "../../shared/apiError";
import { useActionToast } from "../feedback";
import { NO_OWNER_LABEL, Person, personName, type PersonRecord } from "../Person";
import { PersonPicker } from "../pickers/PersonPicker";
import "./owner-field.css";

/** Saves the chosen member as the record's owner and resolves with the new owner, or `null` when the reply names nobody. */
export type OwnerSave = (memberId: string) => Promise<PersonRecord | null>;

export type OwnerFieldProps = {
  access: WorkspaceAccess;
  /** The record's owner, or `null` for no owner. */
  owner: PersonRecord | null;
  /** Whether the record still lets the owner own work; `false` shows `No longer an operator`. */
  operator?: boolean;
  /** Whether this viewer may change the owner: the same check as the record's own edit action. */
  canChange: boolean;
  onSave: OwnerSave;
  /** The role an owner must hold. */
  role?: AssignmentRole;
  onAuthFailure?: (error?: ApiError) => void;
};

const CURRENT_OWNER_REASON = "Current owner";

function isAuthFailure(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
}

/**
 * A record's owner. A viewer who may change it gets a borderless selector (Astryx `ComplexSelector`, ghost) whose
 * popup is the member picker: choosing a person saves at once, the selector keeps focus, and a failed save keeps
 * the old owner and says so in a toast. Everyone else reads the owner as text (`Person`).
 */
export function OwnerField({
  access,
  owner,
  operator,
  canChange,
  onSave,
  role = "operator",
  onAuthFailure,
}: OwnerFieldProps) {
  const toast = useActionToast();
  // The owner a save returned, kept until the record itself names a different owner than it did at the save.
  const [saved, setSaved] = useState<{ before: string | null; person: PersonRecord } | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);

  const current = owner?.id ?? null;
  const fresh = saved !== null && saved.before === current;
  const shown = fresh ? saved.person : owner;
  const shownOperator = fresh ? undefined : operator;

  if (!canChange) return <Person person={shown} operator={shownOperator} inline />;

  async function save(memberId: string) {
    if (memberId === "" || memberId === shown?.id || pending.current) return;
    pending.current = true;
    setBusy(true);
    try {
      const next = await onSave(memberId);
      if (next) setSaved({ before: current, person: next });
      toast.done("Owner updated.");
    } catch (failure: unknown) {
      if (isAuthFailure(failure)) onAuthFailure?.(failure);
      toast.failed("The owner could not be changed.", { retry: () => void save(memberId) });
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  const name = shown ? personName(shown) : NO_OWNER_LABEL;

  return (
    <ComplexSelector<string>
      label="Owner"
      isLabelHidden
      aria-label={`Owner: ${name}`}
      variant="ghost"
      // The trigger is as wide as the owner's name, so its chevron sits beside the name, not at the cell's far edge.
      width="fit-content"
      value={shown?.id ?? ""}
      isLoading={busy}
      triggerLabel={<Person person={shown} operator={shownOperator} inline />}
      controlClassName="oc-owner-field"
    >
      {(_value, _commit, close) => (
        <div
          // One Escape closes the whole picker, list included, and focus goes back to the owner.
          onKeyDownCapture={(event: KeyboardEvent<HTMLDivElement>) => {
            if (event.key !== "Escape" || event.nativeEvent.isComposing) return;
            event.preventDefault();
            close();
          }}
        >
          <PersonPicker
            access={access}
            role={role}
            label="Owner"
            value=""
            onAuthFailure={(error) => {
              close();
              onAuthFailure?.(error);
            }}
            disabledMemberReason={(memberId) => (memberId === shown?.id ? CURRENT_OWNER_REASON : undefined)}
            onChange={(memberId) => {
              if (memberId === "") return;
              close();
              void save(memberId);
            }}
          />
        </div>
      )}
    </ComplexSelector>
  );
}
