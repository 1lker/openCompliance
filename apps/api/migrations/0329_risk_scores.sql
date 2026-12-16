-- Five-point likelihood and impact scores for program risks and vendors.
--
-- The low/medium/high columns stay: every reader that only knows the three bands keeps
-- working, and each band is now derived from its score (1-2 low, 3 medium, 4-5 high).
-- Existing ratings map onto the scale at the band's centre or edge: low 1, medium 3, high 5.
-- A writer that still sets only the band gets that score; a writer that sets a score gets
-- its band. A row whose band and score disagree is refused.

CREATE FUNCTION risk_score_level(score smallint) RETURNS risk_level
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN CASE
        WHEN score IS NULL THEN NULL
        WHEN score <= 2 THEN 'low'::risk_level
        WHEN score = 3 THEN 'medium'::risk_level
        ELSE 'high'::risk_level
    END;

CREATE FUNCTION risk_level_score(level risk_level) RETURNS smallint
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN CASE level
        WHEN 'low' THEN 1::smallint
        WHEN 'medium' THEN 3::smallint
        WHEN 'high' THEN 5::smallint
    END;

-- Program risks and their revisions.
ALTER TABLE program_risks
    ADD COLUMN likelihood_score smallint CHECK (likelihood_score BETWEEN 1 AND 5),
    ADD COLUMN impact_score smallint CHECK (impact_score BETWEEN 1 AND 5),
    ADD COLUMN residual_likelihood_score smallint CHECK (residual_likelihood_score BETWEEN 1 AND 5),
    ADD COLUMN residual_impact_score smallint CHECK (residual_impact_score BETWEEN 1 AND 5);

ALTER TABLE program_risk_revisions
    ADD COLUMN likelihood_score smallint CHECK (likelihood_score BETWEEN 1 AND 5),
    ADD COLUMN impact_score smallint CHECK (impact_score BETWEEN 1 AND 5),
    ADD COLUMN residual_likelihood_score smallint CHECK (residual_likelihood_score BETWEEN 1 AND 5),
    ADD COLUMN residual_impact_score smallint CHECK (residual_impact_score BETWEEN 1 AND 5);

UPDATE program_risks SET
    likelihood_score = risk_level_score(likelihood),
    impact_score = risk_level_score(impact),
    residual_likelihood_score = risk_level_score(residual_likelihood),
    residual_impact_score = risk_level_score(residual_impact);

UPDATE program_risk_revisions SET
    likelihood_score = risk_level_score(likelihood),
    impact_score = risk_level_score(impact),
    residual_likelihood_score = risk_level_score(residual_likelihood),
    residual_impact_score = risk_level_score(residual_impact);

-- A writer may set a band, a score or both. On an update, whichever of the pair changed alone
-- carries the other with it. A new revision that names only a band keeps the previous revision's
-- score while the band is unchanged, so a writer that copies the bands (an owner change) never
-- rewrites a score. Any score still unset takes its band's score, and any band its score's band.
CREATE FUNCTION settle_program_risk_scores() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    previous record;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.likelihood IS DISTINCT FROM OLD.likelihood AND NEW.likelihood_score IS NOT DISTINCT FROM OLD.likelihood_score THEN
            NEW.likelihood_score := risk_level_score(NEW.likelihood);
        ELSIF NEW.likelihood_score IS DISTINCT FROM OLD.likelihood_score AND NEW.likelihood IS NOT DISTINCT FROM OLD.likelihood THEN
            NEW.likelihood := risk_score_level(NEW.likelihood_score);
        END IF;
        IF NEW.impact IS DISTINCT FROM OLD.impact AND NEW.impact_score IS NOT DISTINCT FROM OLD.impact_score THEN
            NEW.impact_score := risk_level_score(NEW.impact);
        ELSIF NEW.impact_score IS DISTINCT FROM OLD.impact_score AND NEW.impact IS NOT DISTINCT FROM OLD.impact THEN
            NEW.impact := risk_score_level(NEW.impact_score);
        END IF;
        IF NEW.residual_likelihood IS DISTINCT FROM OLD.residual_likelihood AND NEW.residual_likelihood_score IS NOT DISTINCT FROM OLD.residual_likelihood_score THEN
            NEW.residual_likelihood_score := risk_level_score(NEW.residual_likelihood);
        ELSIF NEW.residual_likelihood_score IS DISTINCT FROM OLD.residual_likelihood_score AND NEW.residual_likelihood IS NOT DISTINCT FROM OLD.residual_likelihood THEN
            NEW.residual_likelihood := risk_score_level(NEW.residual_likelihood_score);
        END IF;
        IF NEW.residual_impact IS DISTINCT FROM OLD.residual_impact AND NEW.residual_impact_score IS NOT DISTINCT FROM OLD.residual_impact_score THEN
            NEW.residual_impact_score := risk_level_score(NEW.residual_impact);
        ELSIF NEW.residual_impact_score IS DISTINCT FROM OLD.residual_impact_score AND NEW.residual_impact IS NOT DISTINCT FROM OLD.residual_impact THEN
            NEW.residual_impact := risk_score_level(NEW.residual_impact_score);
        END IF;
    ELSIF TG_TABLE_NAME = 'program_risk_revisions' THEN
        SELECT likelihood, likelihood_score, impact, impact_score, residual_likelihood, residual_likelihood_score, residual_impact, residual_impact_score
        INTO previous
        FROM program_risk_revisions
        WHERE workspace_id = NEW.workspace_id AND risk_id = NEW.risk_id AND revision = NEW.revision - 1;
        IF NOT FOUND AND NEW.revision = 2 THEN
            -- A risk's first revision is its own row.
            SELECT likelihood, likelihood_score, impact, impact_score, residual_likelihood, residual_likelihood_score,
                   residual_impact, residual_impact_score
            INTO previous
            FROM program_risks
            WHERE workspace_id = NEW.workspace_id AND id = NEW.risk_id;
        END IF;
        IF FOUND THEN
            IF NEW.likelihood_score IS NULL AND NEW.likelihood IS NOT NULL AND NEW.likelihood = previous.likelihood THEN
                NEW.likelihood_score := previous.likelihood_score;
            END IF;
            IF NEW.impact_score IS NULL AND NEW.impact IS NOT NULL AND NEW.impact = previous.impact THEN
                NEW.impact_score := previous.impact_score;
            END IF;
            IF NEW.residual_likelihood_score IS NULL AND NEW.residual_likelihood IS NOT NULL AND NEW.residual_likelihood = previous.residual_likelihood THEN
                NEW.residual_likelihood_score := previous.residual_likelihood_score;
            END IF;
            IF NEW.residual_impact_score IS NULL AND NEW.residual_impact IS NOT NULL AND NEW.residual_impact = previous.residual_impact THEN
                NEW.residual_impact_score := previous.residual_impact_score;
            END IF;
        END IF;
    END IF;
    NEW.likelihood_score := COALESCE(NEW.likelihood_score, risk_level_score(NEW.likelihood));
    NEW.impact_score := COALESCE(NEW.impact_score, risk_level_score(NEW.impact));
    NEW.residual_likelihood_score :=
        COALESCE(NEW.residual_likelihood_score, risk_level_score(NEW.residual_likelihood));
    NEW.residual_impact_score := COALESCE(NEW.residual_impact_score, risk_level_score(NEW.residual_impact));
    NEW.likelihood := COALESCE(NEW.likelihood, risk_score_level(NEW.likelihood_score));
    NEW.impact := COALESCE(NEW.impact, risk_score_level(NEW.impact_score));
    NEW.residual_likelihood := COALESCE(NEW.residual_likelihood, risk_score_level(NEW.residual_likelihood_score));
    NEW.residual_impact := COALESCE(NEW.residual_impact, risk_score_level(NEW.residual_impact_score));
    RETURN NEW;
END;
$$;

CREATE TRIGGER settle_program_risk_scores
    BEFORE INSERT OR UPDATE ON program_risks
    FOR EACH ROW EXECUTE FUNCTION settle_program_risk_scores();

CREATE TRIGGER settle_program_risk_revision_scores
    BEFORE INSERT OR UPDATE ON program_risk_revisions
    FOR EACH ROW EXECUTE FUNCTION settle_program_risk_scores();

ALTER TABLE program_risks
    ADD CONSTRAINT program_risk_score_bands CHECK (
        likelihood IS NOT DISTINCT FROM risk_score_level(likelihood_score)
        AND impact IS NOT DISTINCT FROM risk_score_level(impact_score)
        AND residual_likelihood IS NOT DISTINCT FROM risk_score_level(residual_likelihood_score)
        AND residual_impact IS NOT DISTINCT FROM risk_score_level(residual_impact_score)
    );

ALTER TABLE program_risk_revisions
    ADD CONSTRAINT program_risk_revision_score_bands CHECK (
        likelihood IS NOT DISTINCT FROM risk_score_level(likelihood_score)
        AND impact IS NOT DISTINCT FROM risk_score_level(impact_score)
        AND residual_likelihood IS NOT DISTINCT FROM risk_score_level(residual_likelihood_score)
        AND residual_impact IS NOT DISTINCT FROM risk_score_level(residual_impact_score)
    );

CREATE OR REPLACE VIEW program_risk_snapshots AS
SELECT workspace_id, id AS risk_id, 1 AS revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale,
       created_at AS revised_at, created_by_member_id AS revised_by_member_id,
       residual_likelihood, residual_impact, annex_a_codes,
       likelihood_score, impact_score, residual_likelihood_score, residual_impact_score
FROM program_risks
UNION ALL
SELECT workspace_id, risk_id, revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale, revised_at, revised_by_member_id,
       residual_likelihood, residual_impact, annex_a_codes,
       likelihood_score, impact_score, residual_likelihood_score, residual_impact_score
FROM program_risk_revisions;

-- Vendors: inherent and residual likelihood and impact, and the chosen treatment.
-- The single inherent and residual bands stay, derived as the higher band of the pair.
ALTER TABLE vendor_revisions
    ADD COLUMN inherent_likelihood smallint CHECK (inherent_likelihood BETWEEN 1 AND 5),
    ADD COLUMN inherent_impact smallint CHECK (inherent_impact BETWEEN 1 AND 5),
    ADD COLUMN residual_likelihood smallint CHECK (residual_likelihood BETWEEN 1 AND 5),
    ADD COLUMN residual_impact smallint CHECK (residual_impact BETWEEN 1 AND 5),
    ADD COLUMN risk_treatment risk_treatment_strategy;

UPDATE vendor_revisions SET
    inherent_likelihood = risk_level_score(inherent_risk),
    inherent_impact = risk_level_score(inherent_risk),
    residual_likelihood = risk_level_score(residual_risk),
    residual_impact = risk_level_score(residual_risk);

ALTER TABLE vendor_revisions
    ADD CONSTRAINT vendor_risk_score_pairs CHECK (
        (inherent_likelihood IS NULL) = (inherent_impact IS NULL)
        AND (residual_likelihood IS NULL) = (residual_impact IS NULL)
        AND (residual_likelihood IS NULL OR inherent_likelihood IS NOT NULL)
        AND (risk_treatment IS NULL OR inherent_likelihood IS NOT NULL)
    ),
    ADD CONSTRAINT vendor_risk_score_bands CHECK (
        inherent_likelihood IS NULL
        OR inherent_risk = GREATEST(risk_score_level(inherent_likelihood), risk_score_level(inherent_impact))
    ),
    ADD CONSTRAINT vendor_residual_score_bands CHECK (
        residual_likelihood IS NULL
        OR residual_risk = GREATEST(risk_score_level(residual_likelihood), risk_score_level(residual_impact))
    ),
    ADD CONSTRAINT vendor_residual_score_order CHECK (
        residual_likelihood IS NULL
        OR residual_likelihood * residual_impact <= inherent_likelihood * inherent_impact
    );

CREATE OR REPLACE FUNCTION inherit_vendor_contacts_and_risks() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.revision > 1 THEN
        SELECT contact_ids, inherent_risk, residual_risk,
               inherent_likelihood, inherent_impact, residual_likelihood, residual_impact, risk_treatment
        INTO STRICT NEW.contact_ids, NEW.inherent_risk, NEW.residual_risk,
             NEW.inherent_likelihood, NEW.inherent_impact, NEW.residual_likelihood, NEW.residual_impact,
             NEW.risk_treatment
        FROM vendor_revisions
        WHERE workspace_id = NEW.workspace_id AND vendor_id = NEW.vendor_id
          AND revision = NEW.revision - 1;
    ELSE
        NEW.contact_ids := '{}';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE VIEW vendor_current AS
SELECT DISTINCT ON (workspace_id, vendor_id) *
FROM vendor_revisions
ORDER BY workspace_id, vendor_id, revision DESC;
