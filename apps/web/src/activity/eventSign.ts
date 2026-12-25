import type { TimelineEntryProps } from "../ui/layout";

type EventSign = Pick<TimelineEntryProps, "icon" | "tone">;

/** What the last words of an event's kind say happened, first match wins. Most events carry no tone. */
const SIGNS: readonly (readonly [RegExp, EventSign])[] = [
  [/comment_(added|edited)$|message_posted$|_responded$|answer_(prepared|sent)$/, { icon: "oc:markChat" }],
  [/(_approved|_signed_off|_signed_off_by_participant|approval_recorded)$/, { icon: "oc:approved", tone: "success" }],
  [/(_rejected|_refused|_denied|_declined)$/, { icon: "oc:revoked", tone: "error" }],
  [/_reopened$/, { icon: "oc:withdrawn", tone: "warning" }],
  [/(_read|_viewed)$/, { icon: "oc:preview" }],
  [/(_downloaded|_exported)$/, { icon: "oc:download" }],
  [/^(signed_(in|out)|break_glass_sign_in|sign_in_|password_|passkey_|recovery_code)|_(role|access)_(changed|assigned)$/, { icon: "oc:locked" }],
  [/^api_token_|_token_|_secret_/, { icon: "oc:apiTokens" }],
  [/(_disconnected|_turned_off)$/, { icon: "oc:notConnected" }],
  [/(_connected|_reconnected|_collected|_captured|_synced|_turned_on)$|schedule_(configured|changed)$|scim_sync$/, { icon: "oc:connected" }],
  [/(_requested|_submitted|_sent|_reminded|_proposed|_issued|_invited|_released|_published)$/, { icon: "oc:sent" }],
  [/(_assigned|_reassigned|_owner_changed|_holder_changed|_manager_changed)$/, { icon: "oc:members" }],
  [/(_reviewed|_inspected|_tested|_verified)$/, { icon: "oc:inReview" }],
  [/(_closed|_completed|_resolved|_accepted|_confirmed|_acknowledged|_fixed|_implemented)$/, { icon: "oc:statusOn" }],
  [/(_retired|_ended)$/, { icon: "oc:retired" }],
  [/(_removed|_deleted|_unlinked|_unmapped|_unpinned|_unselected|_revoked|_withdrawn|_discarded|_dismissed)$/, { icon: "oc:dismissed" }],
  [/(_revised|_updated|_edited|_saved|_changed|_configured|_decided|_set|_rotated|_corrected|_extended)$/, { icon: "oc:draft" }],
  [/(_created|_added|_attached|_linked|_mapped|_recorded|_uploaded|_imported|_started|_opened|_selected|_pinned|_placed|_activated)$/, { icon: "oc:add" }],
];

const OTHER: EventSign = { icon: "oc:activityLog" };

/** The sign of an activity event on its timeline, read from its kind, so a new kind gets a fitting one by itself. */
export function eventSign(kind: string): EventSign {
  return SIGNS.find(([ending]) => ending.test(kind))?.[1] ?? OTHER;
}
