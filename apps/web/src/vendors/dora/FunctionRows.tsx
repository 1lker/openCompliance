import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useTranslation } from "react-i18next";
import { InlineFacts, ListRow, Rows } from "../../ui/layout";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { formatInlineCount } from "../labels";
import { companiesOf } from "./facts";
import { MissingFacts } from "./MissingFacts";
import type { DoraFunction, DoraRegister } from "./transport";

/** The financial entity's functions, each with what the register still lacks about it. */
export function FunctionRows({ register, onOpen, onRemove }: {
  register: DoraRegister;
  onOpen: (number: number) => void;
  onRemove: (row: DoraFunction) => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const companies = companiesOf(register, t("unnamedEntity"));
  return (
    <Rows aria-label={t("functions")}>
      {register.functions.map(({ function: row, missing, contracts }) => {
        const facts = [
          `F${row.number}`,
          ...(companies.length > 1 ? companies.filter(({ number }) => number === row.company).map(({ name }) => <bdi>{name}</bdi>) : []),
          ...(row.isSupport ? [t("supportFunction")] : row.activity ? [<bdi>{row.activity}</bdi>] : []),
          ...(row.criticality === "yes" ? [t("critical")] : []),
          ...(contracts > 0 ? [t("contracts", { count: contracts, number: formatInlineCount(contracts) })] : []),
        ];
        return (
          <ListRow key={row.number} title={row.name} onActivate={() => onOpen(row.number!)} wrapMeta keepsMenuSlot
            status={<MissingFactsText count={missing.length} />}
            meta={<InlineFacts items={facts} />}
            body={missing.length > 0 ? <MissingFacts gaps={missing} /> : undefined}
            menu={contracts === 0 ? (
              <MoreMenu label={tVendor("moreActions", { name: row.name })} alignment="end"
                items={[{ label: tVendor("remove"), variant: "destructive", onClick: () => onRemove(row) }]} />
            ) : undefined} />
        );
      })}
    </Rows>
  );
}
