-- Suppression rules: roles that are expected to look the way they do (AWS Control Tower's execution role, StackSets
-- execution roles...), so their findings are decided automatically instead of waiting in the inbox. A rule matches
-- role names by pattern (* and ?), optionally only some kinds of finding and some accounts. The worker writes a
-- decision on every open finding that matches (Accept, or Keep for findings about one action), tagged with the rule,
-- and keeps doing so for findings that appear later. A decision a person made is never replaced. Deleting, disabling
-- or editing a rule takes its decisions away; a rule past its review date stops applying.
CREATE TABLE finding_suppressions (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  patterns    text[] NOT NULL,                 -- role names (or Google Cloud labels), * and ? as wildcards, case ignored
  likes       text[] NOT NULL,                 -- the same patterns for ILIKE (written by the app from patterns)
  categories  text[] NOT NULL DEFAULT '{}',    -- kinds of finding it covers; empty: every kind
  accounts    uuid[] NOT NULL DEFAULT '{}',    -- cloud_accounts it covers; empty: every account (and Google Cloud)
  note        text NOT NULL,
  review_by   date,                            -- after this day the rule stops applying until someone renews it
  enabled     boolean NOT NULL DEFAULT true,
  preset      text,                            -- which built-in suggestion it came from, if any
  created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (cardinality(patterns) BETWEEN 1 AND 50)
);

-- a decision written by a rule; it goes with the rule
ALTER TABLE review_decisions ADD COLUMN suppression_id uuid REFERENCES finding_suppressions(id) ON DELETE CASCADE;
CREATE INDEX review_decisions_suppression ON review_decisions (suppression_id) WHERE suppression_id IS NOT NULL;
