import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { DateText } from "../../ui/DateText";
import { InlineFacts, TightStack } from "../../ui/layout";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { countryName } from "./choices";
import { MissingFacts } from "./MissingFacts";
import { doraRegisterQuery } from "./queries";
import type { IctContract, IctProvider } from "./transport";

/** What the register says is missing about one vendor; nothing while it is not read. */
function useVendorGaps(access: WorkspaceAccess, vendorId: string) {
  return useQuery(doraRegisterQuery(access)).data?.vendors.find(({ id }) => id === vendorId);
}

/** The count of what one contract, or the provider itself, still lacks. */
export function IctMissing({ reference, access, vendorId }: { reference?: string; access: WorkspaceAccess; vendorId: string }) {
  const gaps = useVendorGaps(access, vendorId);
  const missing = reference === undefined ? gaps?.missing : gaps?.contracts.find((contract) => contract.reference === reference)?.missing;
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
