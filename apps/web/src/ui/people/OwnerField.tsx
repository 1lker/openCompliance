import { useTranslation } from "react-i18next";
import { ComplexSelector } from "@astryxdesign/core/ComplexSelector";
import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { WorkspaceAccess } from "../../api";
import type { AssignmentRole } from "../../assignment-members/transport";
import { ApiError, isAuthError } from "../../shared/apiError";
import { createRequestId } from "../../shared/requestId";
import { useActionToast } from "../feedback";
import { isShutOutOwner, Person, personFact, personName, type PersonRecord } from "../Person";
import { PersonPicker, type ReadRoleLabels } from "../pickers/PersonPicker";
import "./owner-field.css";
import type { CONTROL_OWNER, TASK_OWNER } from "../../shared/ownerEligibility";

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
  /** The roles an owner may hold, when more than one may: it replaces `role`. */
  roles?: readonly AssignmentRole[];
  /** Which operators may own the record, when not every operator may: the filter the server applies to the save. */
  eligible?: typeof CONTROL_OWNER | typeof TASK_OWNER;
  readRoleLabels?: ReadRoleLabels;
  isBoundedToCell?: boolean;
  /** What the field names: `Owner` unless the record calls it something else, such as `Holder`. */
  label?: string;
  /** Localized sentences for records that use a role-specific label. */
  messages?: { updated: string; stale: string; failed: string; current: string };
  /** What the field reads with nobody chosen. */
  emptyLabel?: string;
  /** When unset, show the picker action itself in place of a missing-owner status. */
  emptyAction?: string;
  /** The owner's text step: `"supporting"` where the field leads a stacked row's supporting line. */
  size?: "body" | "supporting";
  /** In a list's column: that the owner cannot open the record shows on hover, not beside the name. */
  isInColumn?: boolean;
  onAuthFailure?: (error?: ApiError) => void;
};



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
  roles,
  eligible,
  readRoleLabels,
  isBoundedToCell,
  label: fieldLabel,
  messages,
  emptyLabel: empty,
  emptyAction,
  size = "body",
  isInColumn = false,
  onAuthFailure,
}: OwnerFieldProps) {
  const { t, i18n } = useTranslation("security-operations");
  const label = fieldLabel ?? t("common.owner");
  const emptyLabel = empty ?? t("assignment.noOwner");
  const roleName = label.toLocaleLowerCase(i18n.language);
  const toast = useActionToast();
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  // How often the record's owner has changed on screen, whichever field saved it: a Retry left from an earlier
  // choice never overwrites a newer owner.
  const ownerChanges = useRef(0);
  useEffect(() => {
    ownerChanges.current += 1;
  }, [owner?.id]);

  if (!canChange) return <Person person={owner} operator={operator} size={size} emptyLabel={emptyLabel} inline />;

  async function save(memberId: string, requestId: string) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    const changes = ownerChanges.current;
    try {
      await onSave(memberId, requestId);
      toast.done(messages?.updated ?? t("assignment.updated", { label }));
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAuthFailure?.(failure);
      if (isConflict(failure)) {
        toast.failed(messages?.stale ?? t("assignment.changed"), { reload: onReload });
      } else {
        toast.failed(messages?.failed ?? t("assignment.failure", { role: i18n.language === "en" ? roleName : label }), {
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

  const isShutOut = operator !== false && isShutOutOwner(owner);
  // The selector's name is all a screen reader gets of the trigger, so it carries the note too.
  const name = owner ? (isShutOut ? personFact(owner) : personName(owner)) : emptyAction ?? emptyLabel;
  const shownOwner = owner && isInColumn && isShutOut ? { ...owner, canOpen: undefined } : owner;

  return (
    <ComplexSelector<string>
      label={label}
      isLabelHidden
      aria-label={t("assignment.selection", { label, name })}
      variant="ghost"
      // The trigger is as wide as the owner's name, so its chevron sits beside the name, not at the cell's far edge.
      width="fit-content"
      value={owner?.id ?? ""}
      isLoading={busy}
      isDisabled={busy}
      triggerLabel={!owner && emptyAction
        ? <span className="oc-owner-action">{emptyAction}</span>
        : (
          <span title={shownOwner === owner ? undefined : name}>
            <Person person={shownOwner} operator={operator} size={size} emptyLabel={emptyLabel} inline />
          </span>
        )}
      controlClassName={isBoundedToCell ? "oc-owner-field oc-owner-field-bounded" : "oc-owner-field"}
    >
      {(_value, _commit, close) => (
        <div
          className="oc-owner-search"
          // One Escape closes the whole picker, list included, and focus goes back to the owner.
          onKeyDownCapture={(event: KeyboardEvent<HTMLDivElement>) => {
            if (event.key !== "Escape" || event.nativeEvent.isComposing) return;
            event.preventDefault();
            close();
          }}
        >
          <PersonPicker
            readRoleLabels={readRoleLabels}
            access={access}
            {...(roles ? { roles } : { role })}
            {...eligible}
            label={label}
            value=""
            currentOwnerId={owner?.id ?? ""}
            onAuthFailure={(error) => {
              close();
              onAuthFailure?.(error);
            }}
            disabledMemberReason={(memberId) => memberId === owner?.id
              ? messages?.current ?? t("assignment.current", { role: roleName })
              : undefined}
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
