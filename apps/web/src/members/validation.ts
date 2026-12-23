import { formatInlineCount, translate as adminText } from "../i18n/workspaceAdmin";
import { isValidId } from "../shared/decoders";
import { EMAIL_MAX, OIDC_SUBJECT_MAX_BYTES, TITLE_MAX } from "../shared/limits";
import type { MemberPreset, MemberRole, NewMember, SignInMethod } from "./transport";

export type MemberDraft = {
  memberId?: string;
  displayName: string;
  contactEmail: string;
  role: string | undefined;
  /** Sent only for an operator. */
  presets: readonly MemberPreset[];
  oidcSubject: string;
};

export type AddMemberDraft = Omit<MemberDraft, "memberId">;

export type MemberFieldErrors = Partial<Record<keyof MemberDraft, string>>;

/** Least-privilege permission checked by default when adding an operator on the web (no admin permissions). */
const DEFAULT_OPERATOR_PRESETS: readonly MemberPreset[] = ["contributor"];
const validRoles = new Set<string>(["operator", "reviewer", "tester", "participant"] satisfies MemberRole[]);

export const emptyDraft: AddMemberDraft = {
  displayName: "", contactEmail: "", role: undefined, presets: DEFAULT_OPERATOR_PRESETS, oidcSubject: "",
};

type ValidationMessage = (key: "memberId" | "name" | "nameLimit" | "email" | "role" | "permissions" | "subject") => string;

/** The messages of the member form (`members.validation` in workspace-admin), in the language shown. */
const defaultMessage: ValidationMessage = (key) =>
  adminText(`members.validation.${key}`, { limit: formatInlineCount(TITLE_MAX) });

function hasControl(value: string) {
  return [...value].some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code < 0xa0);
  });
}

/** The server's rule for a contact email, on a value without surrounding spaces. */
export function isEmail(value: string) {
  return /^[^\s@]+@[^\s@]+$/.test(value) && [...value].length <= EMAIL_MAX;
}

export function validateDraft(draft: MemberDraft & { memberId: string }, method: SignInMethod, message?: ValidationMessage):
  { input: NewMember & { newMemberId: string }; errors?: undefined } | { input?: undefined; errors: MemberFieldErrors };
export function validateDraft(draft: MemberDraft, method: SignInMethod, message?: ValidationMessage):
  { input: NewMember; errors?: undefined } | { input?: undefined; errors: MemberFieldErrors };
export function validateDraft(
  draft: MemberDraft,
  method: SignInMethod,
  message: ValidationMessage = defaultMessage,
):
  { input: NewMember; errors?: undefined } | { input?: undefined; errors: MemberFieldErrors } {
  const errors: MemberFieldErrors = {};
  const memberId = draft.memberId?.trim();
  const displayName = draft.displayName.trim();
  const contactEmail = draft.contactEmail.trim();
  const subject = draft.oidcSubject.trim();
  if (draft.memberId !== undefined && (!memberId || !isValidId(memberId))) {
    errors.memberId = message("memberId");
  }
  if (!displayName) {
    errors.displayName = message("name");
  } else if (hasControl(displayName) || [...displayName].length > TITLE_MAX) {
    errors.displayName = message("nameLimit");
  }
  if (contactEmail && !isEmail(contactEmail)) {
    errors.contactEmail = message("email");
  }
  if (!draft.role || !validRoles.has(draft.role)) errors.role = message("role");
  if (draft.role === "operator" && !draft.presets.length) errors.presets = message("permissions");
  if (method === "oidc" && subject && (new TextEncoder().encode(subject).length > OIDC_SUBJECT_MAX_BYTES
    || !/^[\x21-\x7e]+$/.test(subject))) {
    errors.oidcSubject = message("subject");
  }
  if (Object.keys(errors).length) return { errors };
  return {
    input: {
      ...(memberId ? { newMemberId: memberId } : {}),
      displayName,
      contactEmail: contactEmail || null,
      role: draft.role as MemberRole,
      ...(draft.role === "operator" ? { presets: [...draft.presets] } : {}),
      oidcSubject: method === "oidc" && subject ? subject : null,
    },
  };
}
