const MEMBER_PEEK_PREFIX = "member:";

/** The `peek` search parameter that opens a member on the Members page. */
export function formatMemberPeekParam(memberId: string): string {
  return `${MEMBER_PEEK_PREFIX}${memberId}`;
}

export function parseMemberPeekParam(value: string | null): string | null {
  if (!value || !value.startsWith(MEMBER_PEEK_PREFIX)) return null;
  const id = value.slice(MEMBER_PEEK_PREFIX.length).trim();
  return id.length > 0 ? id : null;
}
