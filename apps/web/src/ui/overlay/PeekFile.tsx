import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { InlineFacts } from "../layout/InlineFacts";
import { DownloadAnchor } from "../layout/NavigationLink";
import "./result-card.css";

/** Group each download with the file and version it retrieves. */
export function PeekFile({ name, facts, href, label, downloadLabel }: {
  name: string;
  facts: string[];
  href?: string;
  label: string;
  downloadLabel: string;
}) {
  return (
    <div className="oc-peek-file">
      <span className="oc-peek-file-mark" aria-hidden="true">
        <Icon icon="oc:document" color="inherit" />
      </span>
      <div className="oc-peek-file-name">
        <bdi>{name}</bdi>
        <InlineFacts items={facts} />
      </div>
      {href && (
        <Button
          as={DownloadAnchor}
          href={href}
          variant="secondary"
          icon={<Icon icon="oc:download" size="sm" />}
          label={label}
          aria-label={downloadLabel}
          onClick={(event) => event.stopPropagation()}
        />
      )}
    </div>
  );
}
