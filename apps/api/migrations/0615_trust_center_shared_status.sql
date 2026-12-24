-- One status is stated for a whole framework. A part of SOC 2 that only names a published document shares
-- "Compliant" with the other parts from now on, so its last valid day and its withdrawal count for the framework.
-- Rows saved before get the same status. A withdrawn document proves nothing, so its row stays as it is.
WITH active_part AS (
    SELECT p.workspace_id, p.id
    FROM framework_packs p
    JOIN LATERAL (
        SELECT a.active FROM framework_pack_activations a
        WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
        ORDER BY a.id DESC LIMIT 1
    ) latest ON latest.active
    WHERE NOT p.superseded AND p.origin = 'shipped' AND p.framework IN (
        'aicpa-soc2-security', 'aicpa-soc2-availability', 'aicpa-soc2-confidentiality',
        'aicpa-soc2-processing-integrity', 'aicpa-soc2-privacy')
)
UPDATE trust_center_frameworks silent
SET status = 'compliant'
FROM active_part part, trust_center_documents proof
WHERE silent.status IS NULL
  AND (part.workspace_id, part.id) = (silent.workspace_id, silent.pack_id)
  AND (proof.workspace_id, proof.id) = (silent.workspace_id, silent.certificate_publication_id)
  AND proof.withdrawn_at IS NULL
  AND EXISTS (
      SELECT 1 FROM trust_center_frameworks stated
      JOIN active_part other ON (other.workspace_id, other.id) = (stated.workspace_id, stated.pack_id)
      WHERE stated.workspace_id = silent.workspace_id AND stated.status = 'compliant'
  );
