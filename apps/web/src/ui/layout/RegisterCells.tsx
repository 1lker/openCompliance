import { Icon } from "@astryxdesign/core/Icon";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { CompactRow } from "./CompactRegister";
import { InlineFacts } from "./InlineFacts";

/** Keep a register action beside its title and give supporting facts the full row below. */
export function RegisterTitle({ name, note, facts, action }: {
  name: string;
  note?: string | null;
  facts?: ReactNode[];
  action?: ReactNode;
}) {
  return (
    <CompactRow
      title={<bdi className="oc-register-name">{name}</bdi>}
      actions={action}
      meta={facts ? <InlineFacts items={facts} /> : note && <span className="oc-register-note">{note}</span>}
    />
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
    <Button className="oc-register-upload" variant="secondary" label={label}
      aria-label={accessibleLabel} icon={<Icon icon="upload" size="sm" />} onClick={onClick} />
  );
}
