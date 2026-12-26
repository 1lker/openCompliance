import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTranslation } from "react-i18next";
import { FormSection } from "../../ui/forms/FormSection";
import type { MissingStatus } from "../../ui/forms/useMissingInput";
import { OpenFacts } from "./Choice";
import { services } from "./facts";
import type { IctContract, IctSubcontractor } from "./transport";

/** The option for the vendor itself; a subcontractor's option has a longer value, so no name can equal it. */
const VENDOR = "vendor";
const recipientOption = (name: string) => `subcontractor:${name}`;

/** Who the subcontractor is by name, and its place in the vendor's supply chain. */
export function SubcontractorFields({ row, change, isDisabled, nameStatus, vendorName, contracts, recipients }: {
  row: IctSubcontractor;
  change: (next: Partial<IctSubcontractor>) => void;
  isDisabled: boolean;
  nameStatus: MissingStatus | undefined;
  vendorName: string;
  /** The vendor's contracts. */
  contracts: readonly IctContract[];
  /** The other subcontractors it can serve. */
  recipients: readonly string[];
}) {
  const { t } = useTranslation("dora-register");
  const references = contracts.map(({ reference }) => reference);
  const gone = row.contracts.filter((reference) => !references.includes(reference));
  // Only the services of its contracts, and those chosen before a contract changed.
  const offered = services.filter((service) => row.services.includes(service)
    || contracts.some((contract) => row.contracts.includes(contract.reference) && contract.services.includes(service)));
  const names = [...new Set([...recipients, ...row.recipients])];
  return (
    <FormSection title={t("subcontractor")}>
      <TextInput label={t("subcontractorName")} value={row.name} isDisabled={isDisabled} status={nameStatus} onChange={(name) => change({ name })} />
      <OpenFacts>
        <MultiSelector label={t("fact.subcontractor_contract")} value={row.contracts} triggerDisplay="labels" hasSearch hasClear isDisabled={isDisabled}
          options={[
            ...references.map((reference) => ({ value: reference, label: reference })),
            ...gone.map((reference) => ({ value: reference, label: t("goneContract", { reference }) })),
          ]}
          onChange={(chosen) => change({ contracts: chosen })} />
        <MultiSelector label={t("fact.subcontractor_services")} value={row.services} triggerDisplay="labels" hasSearch hasClear
          isDisabled={isDisabled || offered.length === 0} options={offered.map((value) => ({ value, label: t(`services.${value}`) }))}
          onChange={(values) => change({ services: values as IctSubcontractor["services"] })} />
        {(names.length > 0 || !row.servesVendor) && (
          <MultiSelector label={t("recipient")} value={[...(row.servesVendor ? [VENDOR] : []), ...row.recipients.map(recipientOption)]}
            triggerDisplay="labels" hasSearch isDisabled={isDisabled}
            options={[{ value: VENDOR, label: vendorName }, ...names.map((name) => ({ value: recipientOption(name), label: name }))]}
            onChange={(chosen) => change({
              servesVendor: chosen.includes(VENDOR), recipients: names.filter((name) => chosen.includes(recipientOption(name))),
            })} />
        )}
      </OpenFacts>
    </FormSection>
  );
}
