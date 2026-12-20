import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { InlineFacts } from "../layout/InlineFacts";
import { DownloadAnchor } from "../layout/NavigationLink";
import "./result-card.css";

/**
 * Group each download with the file and version it retrieves. `onPreview` adds `Preview` before `Download`, so the
 * reader can open the file itself in the app; both act on this file and version only.
 */
export function PeekFile({ name, facts, href, label, downloadLabel, onPreview, previewLabel, previewAccessibleLabel }: {
  name: string;
  facts: string[];
  href?: string;
  label: string;
  downloadLabel: string;
  onPreview?: () => void;
  previewLabel?: string;
  previewAccessibleLabel?: string;
}) {
  const download = href && (
    <Button
      as={DownloadAnchor}
      href={href}
      variant="secondary"
      icon={<Icon icon="oc:download" size="sm" />}
      label={label}
      aria-label={downloadLabel}
      onClick={(event) => event.stopPropagation()}
    />
  );
  return (
    <div className="oc-peek-file">
      <span className="oc-peek-file-mark" aria-hidden="true">
        <Icon icon="oc:document" color="inherit" />
      </span>
      <div className="oc-peek-file-name">
        <bdi>{name}</bdi>
        <InlineFacts items={facts} />
      </div>
      {onPreview && previewLabel ? (
        <div className="oc-peek-file-actions">
          <Button
            variant="secondary"
            icon={<Icon icon="oc:preview" size="sm" />}
            label={previewLabel}
            aria-label={previewAccessibleLabel}
            onClick={(event) => {
              event.stopPropagation();
              onPreview();
            }}
          />
          {download}
        </div>
      ) : download}
    </div>
  );
}
