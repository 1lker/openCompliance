ALTER TABLE workspaces
    ADD COLUMN product_name text CHECK (
        product_name = btrim(product_name) AND char_length(product_name) BETWEEN 1 AND 64
        AND product_name !~ '[[:cntrl:]]'
    ),
    ADD COLUMN brand_accent text CHECK (brand_accent IN (
        'green', 'blue', 'teal', 'cyan', 'pink', 'orange', 'amber', 'indigo', 'monochrome'
    ));

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
      WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'workspace_brand_changed');
END $$;
