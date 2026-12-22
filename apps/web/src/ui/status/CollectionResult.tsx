import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DescriptionTip } from "../DescriptionTip";
import type { FactItem } from "../layout/Facts";
import { StatusMark } from "./StatusMark";
import "./collection-result.css";

/** A collection reports source coverage, independently of the checks that use its evidence. */
export function CollectionResult({ status, title, help, reason, facts, action }: {
  status: "complete" | "incomplete" | "conflict";
  title: string;
  help: string;
  reason?: string;
  facts: [FactItem, FactItem];
  action?: ReactNode;
}) {
  return (
    <section className="oc-collection-result" data-state={status} aria-label={title}>
      <div className="oc-collection-summary">
        <div className="oc-collection-heading">
          <StatusMark
            form={status === "complete" ? "done" : "attention"}
            appearance="plain"
            label={<Text type="label" color="primary" weight="semibold">{title}</Text>}
          />
          <DescriptionTip title={title} description={help} />
        </div>
        {reason && <Text as="p">{reason}</Text>}
      </div>
      <dl>
        {facts.map(({ label, value }) => (
          <div key={label}>
            <dt><Text type="supporting" color="secondary">{label}</Text></dt>
            <dd><Text weight="medium">{value}</Text></dd>
          </div>
        ))}
      </dl>
      {action}
    </section>
  );
}
