import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { DateText } from "../../ui/DateText";
import { InlineFacts, TightStack } from "../../ui/layout";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { countryName } from "./choices";
import { MissingFacts } from "./MissingFacts";
import { doraRegisterQuery } from "./queries";
import type { IctContract, IctProvider, IctSubcontractor } from "./transport";

/** What the register says is missing about one vendor; nothing while it is not read. */
function useVendorGaps(access: WorkspaceAccess, vendorId: string) {
  return useQuery(doraRegisterQuery(access)).data?.vendors.find(({ id }) => id === vendorId);
}

/** The count of what one contract or subcontractor, or the provider itself, still lacks. */
export function IctMissing({ reference, subcontractor, access, vendorId }: {
  reference?: string;
  subcontractor?: string;
  access: WorkspaceAccess;
  vendorId: string;
}) {
  const gaps = useVendorGaps(access, vendorId);
  const missing = reference !== undefined ? gaps?.contracts.find((contract) => contract.reference === reference)?.missing
    : subcontractor !== undefined ? gaps?.subcontractors.find(({ name }) => name === subcontractor)?.missing : gaps?.missing;
  return <MissingFactsText count={missing?.length ?? 0} />;
}

export function IctContractFacts({ row, access, vendorId }: { row: IctContract; access: WorkspaceAccess; vendorId: string }) {
  const { t } = useTranslation("dora-register");
  const entry = useVendorGaps(access, vendorId)?.contracts.find(({ reference }) => reference === row.reference);
  const gaps = entry?.missing ?? [];
  const facts = [
    ...row.services.map((service) => t(`services.${service}`)),
    ...(entry?.supportsCritical ? [t("critical")] : []),
    ...(row.endsOn ? [<>{t("fact.end_date")} <DateText value={row.endsOn} /></>] : []),
  ];
  return (
    <TightStack>
      {facts.length > 0 && <InlineFacts items={facts} />}
      {gaps.length > 0 && <MissingFacts gaps={gaps} />}
    </TightStack>
  );
}

export function IctProviderFacts({ row, access, vendorId }: { row: IctProvider; access: WorkspaceAccess; vendorId: string }) {
  const { t } = useTranslation("dora-register");
  const gaps = useVendorGaps(access, vendorId)?.missing ?? [];
  const facts = [
    ...(row.code && row.codeType ? [`${t(`codeTypes.${row.codeType}`)} ${row.code}`] : []),
    ...(row.country ? [countryName(row.country)] : []),
  ];
  return (
    <TightStack>
      {facts.length > 0 && <InlineFacts items={facts} />}
      {gaps.length > 0 && <MissingFacts gaps={gaps} />}
    </TightStack>
  );
}

export function IctSubcontractorFacts({ row, access, vendorId, vendorName }: {
  row: IctSubcontractor;
  access: WorkspaceAccess;
  vendorId: string;
  vendorName: string;
}) {
  const { t } = useTranslation("dora-register");
  const gaps = useVendorGaps(access, vendorId)?.subcontractors.find(({ name }) => name === row.name)?.missing ?? [];
  const { code, codeType, country } = row.provider;
  const facts = [
    ...row.contracts.map((reference) => <bdi key={reference}>{reference}</bdi>),
    // One that serves the vendor alone needs no word for it.
    ...(row.recipients.length > 0
      ? [<>{t("recipient")} <bdi>{[...(row.servesVendor ? [vendorName] : []), ...row.recipients].join(", ")}</bdi></>] : []),
    ...(code && codeType ? [`${t(`codeTypes.${codeType}`)} ${code}`] : []),
    ...(country ? [countryName(country)] : []),
  ];
  return (
    <TightStack>
      {facts.length > 0 && <InlineFacts items={facts} />}
      {gaps.length > 0 && <MissingFacts gaps={gaps} />}
    </TightStack>
  );
}
