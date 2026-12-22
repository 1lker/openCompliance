-- How the public Trust Center page is laid out. The page ships three designs that show the same
-- sections: 'classic' (one reading column under a top bar), 'sidebar' (the sections beside a list
-- of them) and 'grid' (every section a card on a grid). A page that never chose keeps 'classic'.
ALTER TABLE trust_center_settings
    ADD COLUMN design text NOT NULL DEFAULT 'classic' CHECK (design IN ('classic', 'sidebar', 'grid'));
