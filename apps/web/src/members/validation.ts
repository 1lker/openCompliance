import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { isValidId } from "../shared/decoders";
import { EMAIL_MAX, OIDC_SUBJECT_MAX_BYTES, TITLE_MAX } from "../shared/limits";
import {
  DEFAULT_OPERATOR_PRESETS, memberRoles, type MemberPreset, type MemberRole, type NewMember, type SignInMethod,
} from "./transport";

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

export const emptyDraft: AddMemberDraft = {
  displayName: "", contactEmail: "", role: undefined, presets: DEFAULT_OPERATOR_PRESETS, oidcSubject: "",
};

function hasControl(value: string) {
  return [...value].some((character) => {
    const code = character.codePointAt(0) ?? 0;
    return code < 0x20 || (code >= 0x7f && code < 0xa0);
  });
}

export function validateDraft(draft: MemberDraft & { memberId: string }, method: SignInMethod):
  { input: NewMember & { newMemberId: string }; errors?: undefined } | { input?: undefined; errors: MemberFieldErrors };
export function validateDraft(draft: MemberDraft, method: SignInMethod):
  { input: NewMember; errors?: undefined } | { input?: undefined; errors: MemberFieldErrors };
export function validateDraft(draft: MemberDraft, method: SignInMethod):
  { input: NewMember; errors?: undefined } | { input?: undefined; errors: MemberFieldErrors } {
  const errors: MemberFieldErrors = {};
  const memberId = draft.memberId?.trim();
  const displayName = draft.displayName.trim();
  const contactEmail = draft.contactEmail.trim();
  const subject = draft.oidcSubject.trim();
  if (draft.memberId !== undefined && (!memberId || !isValidId(memberId))) {
    errors.memberId = translate("members.validation.memberId");
  }
  if (!displayName) {
    errors.displayName = translate("members.validation.name");
  } else if (hasControl(displayName) || [...displayName].length > TITLE_MAX) {
    errors.displayName = translate("members.validation.nameLimit", { limit: formatInlineCount(TITLE_MAX) });
  }
  if (contactEmail && (!/^[^\s@]+@[^\s@]+$/.test(contactEmail) || [...contactEmail].length > EMAIL_MAX)) {
    errors.contactEmail = translate("members.validation.email");
  }
  if (!draft.role || !(draft.role in memberRoles)) errors.role = translate("members.validation.role");
  if (draft.role === "operator" && !draft.presets.length) errors.presets = translate("members.validation.permissions");
  if (method === "oidc" && subject && (new TextEncoder().encode(subject).length > OIDC_SUBJECT_MAX_BYTES
    || !/^[\x21-\x7e]+$/.test(subject))) {
    errors.oidcSubject = translate("members.validation.subject");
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
