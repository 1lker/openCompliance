import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { InlineFacts } from "./InlineFacts";
import { RowHoverActions } from "./Rows";

/** A two-line register title on phones, a single line in a wide column. */
export function RegisterTitle({ name, note, facts, action }: {
  name: string;
  note?: string | null;
  facts?: ReactNode[];
  action?: ReactNode;
}) {
  return (
    <div className="oc-register-title" data-stacked={facts ? "true" : undefined}>
      <span className="oc-register-name" title={name}><bdi>{name}</bdi></span>
      {action}
      {note && <span className="oc-register-note">{note}</span>}
      {facts && <InlineFacts items={facts} />}
    </div>
  );
}

export function RegisterReference({ href, children }: { href: string; children: string }) {
  return <Link className="oc-register-reference" href={href}><bdi title={children}>{children}</bdi></Link>;
}

export function RegisterUpload({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <RowHoverActions>
      <IconButton className="oc-register-upload" variant="secondary" size="sm" label={label} tooltip={label}
        icon={<Icon icon="upload" size="sm" />} onClick={onClick} />
    </RowHoverActions>
  );
}
