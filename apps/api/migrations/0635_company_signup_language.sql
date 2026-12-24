-- The language the registration page was read in: the emails about the registration are written in it, and the
-- workspace it creates starts with it.
ALTER TABLE company_signup_requests
    ADD COLUMN language text NOT NULL DEFAULT 'en'
        CHECK (language ~ '^[a-z]{2,3}(-[A-Z]{2})?$');
