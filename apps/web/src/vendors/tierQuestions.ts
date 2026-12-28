import type { Tiering, Vendor, VendorTier } from "./transport";

const TIER_RANK: Record<VendorTier, number> = { low: 0, medium: 1, high: 2 };

export function higherTier(left: VendorTier, right: VendorTier): VendorTier {
  return TIER_RANK[right] > TIER_RANK[left] ? right : left;
}

/** The tier that the data shared with a vendor sets on its own, before any question is answered. */
export function baselineTierOf(vendor: Vendor, tiering: Tiering): VendorTier {
  return (vendor.dataShared && tiering.dataShared.tiers[vendor.dataShared]) ?? "low";
}

/** The tier questions that can still raise the tier above what the data shared already sets. */
export function applicableTierQuestions(vendor: Vendor, tiering: Tiering) {
  const baseline = baselineTierOf(vendor, tiering);
  return tiering.questions.filter((question) =>
    question.options.some((option) => TIER_RANK[option.tier] > TIER_RANK[baseline]),
  );
}
