import { Icon } from "@astryxdesign/core/Icon";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { InlineFacts } from "./InlineFacts";

/** Keep a register action beside its title and give supporting facts the full row below. */
export function RegisterTitle({ name, note, facts, action }: {
  name: string;
  note?: string | null;
  facts?: ReactNode[];
  action?: ReactNode;
}) {
  return (
    <div className="oc-register-title" data-stacked={facts ? "true" : undefined}>
      <span className="oc-register-name"><bdi>{name}</bdi></span>
      {action}
      {note && <span className="oc-register-note">{note}</span>}
      {facts && <InlineFacts items={facts} />}
    </div>
  );
}

export function RegisterReference({ href, children }: { href: string; children: string }) {
  return <Link className="oc-register-reference" href={href}><bdi>{children}</bdi></Link>;
}

export function RegisterUpload({ label, accessibleLabel, onClick }: {
  label: string;
  accessibleLabel: string;
  onClick: () => void;
}) {
  return (
    <Button className="oc-register-upload" variant="secondary" size="sm" label={label}
      aria-label={accessibleLabel} icon={<Icon icon="upload" size="sm" />} onClick={onClick} />
  );
}
