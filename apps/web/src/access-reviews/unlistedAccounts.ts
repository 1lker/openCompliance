import { i18n } from "../i18n";
import { translate } from "../i18n/accessReviews";
import { reviewProviders } from "./ReviewSystems";
import type { AccessReviewDetail } from "./transport";

/**
 * The accounts a system has that its connector does not read, so the review cannot show them. Somebody who sees only
 * part of a review is told about the systems of that part.
 */
export function unlistedAccounts({ review, accounts, allAccounts }: AccessReviewDetail): string | null {
  const providers = allAccounts ? reviewProviders(review) : accounts.map((account) => account.provider);
  const missing = [
    ...(providers.includes("notion") ? [translate("notionGuests")] : []),
    ...(providers.includes("doppler") ? [translate("dopplerServiceAccounts")] : []),
  ];
  return missing.length > 0 ? new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(missing) : null;
}
