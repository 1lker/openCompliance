#!/usr/bin/env bash
# Takes superuser rights from the app's role in the bundled PostgreSQL of an existing Docker Compose
# install. New installs start this way. Optional: no update needs it, and data and password stay the same.
#
#   docker compose stop app
#   scripts/restrict-database-role.sh [Compose options, such as -p NAME -f FILE]
#   docker compose up -d --wait
#
# The first superuser of a PostgreSQL server can't lose that right. So the role is renamed to postgres,
# left without a password (it then signs in only inside the container), and a new role takes its name,
# its password and the app's databases. Run it again after an interruption: it finishes what is left.
set -euo pipefail
fail() { printf '%s\n' "$*" >&2; exit 1; }
compose() { docker compose ${options[@]+"${options[@]}"} "$@"; }
options=("$@")

running=$(compose ps --status running --services)
grep -qx db <<<"$running" || fail 'Start the bundled database first: docker compose up -d db'
! grep -qx app <<<"$running" || fail 'Stop the app first: docker compose stop app'

# sql ROLE DATABASE, with the statements on standard input: all of them, or none.
sql() { compose exec -T -e PGOPTIONS=--client-min-messages=warning db psql -X -qAt --no-password -v ON_ERROR_STOP=1 --single-transaction -U "$1" -d "$2" -f -; }

superuser() { sql portable postgres <<<"SELECT rolsuper FROM pg_roles WHERE rolname = 'portable'"; }

if [ "$(superuser)" = t ]; then
    postgres=$(sql portable postgres <<<"SELECT oid = 10 AND rolsuper FROM pg_roles WHERE rolname = 'postgres'")
    [ "$postgres" != f ] ||
        fail 'This server already has a role named postgres, so its roles were changed by hand. Nothing was changed.'
fi
# Changed before and given its rights back since (docs/self-hosting.md): only those go.
if [ "${postgres:-}" = t ]; then
    sql postgres postgres <<<'ALTER ROLE portable NOSUPERUSER'
elif [ "$(superuser)" = t ]; then
    # A rename clears an MD5 password, so only a SCRAM one, PostgreSQL 14's default and later, can be kept.
    if [ "$(sql portable postgres <<<"SELECT rolpassword LIKE 'SCRAM-SHA-256$%' FROM pg_authid WHERE rolname = 'portable'")" != t ]; then
        fail "The password of portable is stored in an old form that can't be kept. Set the same password again (\\password in psql -U portable), then run this again. Nothing was changed."
    fi
    # A role can't rename itself, so another superuser does it and goes again.
    sql portable postgres <<'SQL'
DROP ROLE IF EXISTS open_compliance_role_change;
CREATE ROLE open_compliance_role_change SUPERUSER LOGIN;
SQL
    sql open_compliance_role_change postgres <<'SQL'
ALTER ROLE portable RENAME TO postgres;
DO $$
DECLARE name text;
BEGIN
    EXECUTE (SELECT format('CREATE ROLE portable LOGIN CREATEDB PASSWORD %L', rolpassword)
        FROM pg_authid WHERE rolname = 'postgres');
    FOR name IN SELECT datname FROM pg_database
        WHERE datdba = 'postgres'::regrole AND datname LIKE 'portable%' LOOP
        EXECUTE format('ALTER DATABASE %I OWNER TO portable', name);
    END LOOP;
END $$;
ALTER ROLE postgres PASSWORD NULL;
SQL
fi

# The app's database, and the copies an update keeps beside it.
databases=$(sql postgres postgres <<<"SELECT datname FROM pg_database WHERE datdba = 'portable'::regrole ORDER BY datname")
while IFS= read -r database; do
    # Copies refuse other connections than a superuser's, which this is.
    sql postgres "$database" <<'SQL'
DO $$
DECLARE item record;
BEGIN
    FOR item IN
        SELECT 'SCHEMA' AS kind, quote_ident(nspname) AS name FROM pg_namespace
        WHERE nspowner = 'postgres'::regrole AND nspname !~ '^pg_' AND nspname NOT IN ('information_schema', 'public')
        UNION ALL
        -- Indexes and a column's own sequence follow their table.
        SELECT CASE relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END,
            c.oid::regclass::text
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relowner = 'postgres'::regrole AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
            AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
            AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                AND d.deptype IN ('a', 'i') AND c.relkind = 'S')
        UNION ALL
        SELECT 'ROUTINE', p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE p.proowner = 'postgres'::regrole AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
        UNION ALL
        SELECT CASE typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, t.oid::regtype::text
        FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE t.typowner = 'postgres'::regrole AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
            AND (t.typtype IN ('e', 'd', 'r')
                OR EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid AND c.relkind = 'c'))
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO portable', item.kind, item.name);
    END LOOP;
END $$;
SQL
done <<<"$databases"
sql postgres postgres <<<'DROP ROLE IF EXISTS open_compliance_role_change'

[ "$(superuser)" = f ] || fail 'The app role still has superuser rights.'
printf '%s\n' 'Done: the app role is no superuser any more. Start the app: docker compose up -d --wait'
