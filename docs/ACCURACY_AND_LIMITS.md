# Accuracy Methodology and Explicit Limits

## What Vigil is not

- Vigil is not a full multi-language SAST or inter-procedural taint analyzer.
- Vigil does not run dynamic penetration tests against a live deployment.
- Vigil does not automatically rewrite user source code.

## Measuring false positives honestly

Rather than publishing invented accuracy numbers, Vigil tracks precision and false-positive rates on checked-in fixture apps (starting with `examples/vulnerable-app` and expanding to a 10-app sample corpus per release). Every rule has paired positive and negative fixtures in `tests/rules-positive-negative.test.ts`.

## Supabase dashboard drift

If a founder enables RLS or edits policies directly in the hosted Supabase dashboard without saving a migration file, local SQL migration scans (`R01`, `R02`, `R14`) cannot observe those changes. Export your live schema (`supabase db dump --schema public > supabase/schema-dump.sql`) before running `vigil scan` to audit live database state alongside repository code.
