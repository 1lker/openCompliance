import { ComplexSelector } from "@astryxdesign/core/ComplexSelector";
import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { WorkspaceAccess } from "../../api";
import type { AssignmentRole } from "../../assignment-members/transport";
import { ApiError } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { useActionToast } from "../feedback";
import { NO_OWNER_LABEL, Person, personName, type PersonRecord } from "../Person";
import { PersonPicker } from "../pickers/PersonPicker";
import "./owner-field.css";

/**
 * Saves the chosen member as the record's owner. It resolves once the record on screen names the new owner and
 * rejects when nothing was saved. A retry of the same choice passes the same request ID, for the endpoints that
 * replay one.
 */
export type OwnerSave = (memberId: string, requestId: string) => Promise<void>;

export type OwnerFieldProps = {
  access: WorkspaceAccess;
  /** The record's owner, or `null` for no owner. The field always shows this owner. */
  owner: PersonRecord | null;
  /** Whether the record still lets the owner own work; `false` shows `No longer an operator`. */
  operator?: boolean;
  /** Whether this viewer may change the owner: the same check as the record's own edit action. */
  canChange: boolean;
  onSave: OwnerSave;
  /** Reads the record again, after a save found that it changed since it was loaded. */
  onReload: () => void;
  /** The role an owner must hold. */
  role?: AssignmentRole;
  /** The owner's text step: `"supporting"` where the field leads a stacked row's supporting line. */
  size?: "body" | "supporting";
  onAuthFailure?: (error?: ApiError) => void;
};

const CURRENT_OWNER_REASON = "Current owner";

function isAuthFailure(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
}

/** The record changed, or was closed, since it was loaded: sending the same choice again cannot succeed. */
function isConflict(failure: unknown): boolean {
  return failure instanceof ApiError && failure.status === 409;
}

/**
 * A record's owner. A viewer who may change it gets a borderless selector (Astryx `ComplexSelector`, ghost) whose
 * popup is the member picker: choosing a person saves at once, the selector keeps focus, and a failed save keeps
 * the old owner and says so in a toast. While a save runs the selector is disabled, so a second choice is never
 * dropped silently. A toast's Retry runs only while the record still has the owner it had when the choice was
 * made, whichever field saved a newer one. Everyone else reads the owner as text (`Person`).
 */
export function OwnerField({
  access,
  owner,
  operator,
  canChange,
  onSave,
  onReload,
  role = "operator",
  size = "body",
  onAuthFailure,
}: OwnerFieldProps) {
  const toast = useActionToast();
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  // How often the record's owner has changed on screen, whichever field saved it: a Retry left from an earlier
  // choice never overwrites a newer owner.
  const ownerChanges = useRef(0);
  useEffect(() => {
    ownerChanges.current += 1;
  }, [owner?.id]);

  if (!canChange) return <Person person={owner} operator={operator} size={size} inline />;

  async function save(memberId: string, requestId: string) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    const changes = ownerChanges.current;
    try {
      await onSave(memberId, requestId);
      toast.done("Owner updated.");
    } catch (failure: unknown) {
      if (isAuthFailure(failure)) onAuthFailure?.(failure);
      if (isConflict(failure)) {
        toast.failed("The record changed since you opened it.", { reload: onReload });
      } else {
        toast.failed("The owner could not be changed.", {
          retry: () => {
            if (ownerChanges.current === changes) void save(memberId, requestId);
          },
        });
      }
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  const name = owner ? personName(owner) : NO_OWNER_LABEL;

  return (
    <ComplexSelector<string>
      label="Owner"
      isLabelHidden
      aria-label={`Owner: ${name}`}
      variant="ghost"
      // The trigger is as wide as the owner's name, so its chevron sits beside the name, not at the cell's far edge.
      width="fit-content"
      value={owner?.id ?? ""}
      isLoading={busy}
      isDisabled={busy}
      triggerLabel={<Person person={owner} operator={operator} size={size} inline />}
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
            disabledMemberReason={(memberId) => (memberId === owner?.id ? CURRENT_OWNER_REASON : undefined)}
            onChange={(memberId) => {
              if (memberId === "" || memberId === owner?.id) return;
              close();
              void save(memberId, createRequestId());
            }}
          />
        </div>
      )}
    </ComplexSelector>
  );
}
