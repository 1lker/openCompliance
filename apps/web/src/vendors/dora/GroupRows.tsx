import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useTranslation } from "react-i18next";
import { InlineFacts, ListRow, Rows } from "../../ui/layout";
import { MissingFactsText } from "../../ui/status/MissingFactsText";
import { countryName } from "./choices";
import { companiesOf } from "./facts";
import { MissingFacts } from "./MissingFacts";
import type { DoraGroupUnit, DoraRegister } from "./transport";

/** The entity that keeps the register, then the other companies of its group and the branches. */
export function GroupRows({ register, label, onOpenEntity, onOpen, onRemove }: {
  register: DoraRegister;
  label: string;
  onOpenEntity: () => void;
  onOpen: (number: number) => void;
  onRemove: (row: DoraGroupUnit) => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const { entity, entityMissing, group } = register;
  const companies = companiesOf(register, t("unnamedEntity"));
  const facts = ({ kind, country, code }: Pick<DoraGroupUnit, "kind" | "country" | "code">) => [
    ...(kind ? [t(`entityKinds.${kind}`)] : []),
    ...(country ? [countryName(country)] : []),
    ...(code ? [code] : []),
  ];
  const own = facts({ ...entity, code: entity.lei });
  return (
    <Rows aria-label={label}>
      <ListRow title={entity.name ?? t("unnamedEntity")} onActivate={onOpenEntity} wrapMeta keepsMenuSlot={group.length > 0}
        status={<MissingFactsText count={entityMissing.length} />}
        meta={own.length > 0 ? <InlineFacts items={own} /> : undefined}
        body={entityMissing.length > 0 ? <MissingFacts gaps={entityMissing} /> : undefined} />
      {group.map(({ unit, missing, isInUse }) => {
        const office = unit.isBranch ? companies.find(({ number }) => number === unit.place.parent) : undefined;
        const items = [
          ...(office ? [<>{t("branchOf")} <bdi>{office.name}</bdi></>] : unit.isBranch ? [t("branch")] : []),
          ...facts(unit),
        ];
        return (
          <ListRow key={unit.number} title={unit.name} onActivate={() => onOpen(unit.number!)} wrapMeta keepsMenuSlot
            status={<MissingFactsText count={missing.length} />}
            meta={items.length > 0 ? <InlineFacts items={items} /> : undefined}
            body={missing.length > 0 ? <MissingFacts gaps={missing} /> : undefined}
            menu={isInUse ? undefined : (
              <MoreMenu label={tVendor("moreActions", { name: unit.name })} alignment="end"
                items={[{ label: tVendor("remove"), variant: "destructive", onClick: () => onRemove(unit) }]} />
            )} />
        );
      })}
    </Rows>
  );
}
