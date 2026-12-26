import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { NavigationRoot } from "../../ui/layout";
import { PeekBlock } from "../../ui/overlay/PeekBlock";
import { PeekPanel } from "../../ui/overlay/PeekPanel";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { vendorMark } from "../catalog";
import { vendorHref } from "../route";
import { useGapNames } from "./MissingFacts";
import type { DoraGap, DoraRegisterVendor } from "./transport";

export const missingCount = ({ missing, contracts, subcontractors }: DoraRegisterVendor) =>
  [...contracts, ...subcontractors].reduce((sum, entry) => sum + entry.missing.length, missing.length);

/** What one vendor still lacks in the register: a block for the provider and one for each contract and subcontractor. */
export function DoraVendorPeek({ vendor, previousId, nextId, onStep, onClose, onNavigate }: {
  vendor: DoraRegisterVendor;
  previousId?: string;
  nextId?: string;
  onStep: (id: string) => void;
  onClose: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const names = useGapNames();
  const block = (title: string, gaps: readonly DoraGap[]) => (
    <PeekBlock title={title}>
      {gaps.length > 0 ? <Text wordBreak="break-word">{t("missing", { facts: names(gaps) })}</Text> : <Text color="secondary">{t("nothingMissing")}</Text>}
    </PeekBlock>
  );
  const lacksFacts = (entries: readonly { missing: readonly DoraGap[] }[]) => entries.some(({ missing }) => missing.length > 0);
  const section = lacksFacts(vendor.contracts) ? "ictContracts" : vendor.missing.length > 0 ? "ictProvider"
    : lacksFacts(vendor.subcontractors) ? "ictSubcontractors" : "ictContracts";
  return (
    <PeekPanel
      title={vendor.name}
      mark={vendorMark(vendor.catalogVendorId) ?? undefined}
      status={<MissingFactsText count={missingCount(vendor)} />}
      isOpen
      focusKey={vendor.id}
      onClose={onClose}
      onPrevious={previousId ? () => onStep(previousId) : undefined}
      onNext={nextId ? () => onStep(nextId) : undefined}
      footer={(
        <NavigationRoot onClick={onNavigate}>
          <Button variant="secondary" label={tVendor("openFullRecord")}
            href={vendorHref(vendor.id, null, section)} />
        </NavigationRoot>
      )}
    >
      {block(t("provider"), vendor.missing)}
      {vendor.contracts.map(({ reference, missing }) => <Fragment key={`contract:${reference}`}>{block(reference, missing)}</Fragment>)}
      {vendor.subcontractors.map(({ name, missing }) => <Fragment key={`subcontractor:${name}`}>{block(name, missing)}</Fragment>)}
    </PeekPanel>
  );
}
