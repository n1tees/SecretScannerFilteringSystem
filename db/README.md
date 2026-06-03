# Database

PostgreSQL stores the results of SARIF processing and every cascade decision.

Main tables:

- `scan_run` - one pipeline run for an uploaded SARIF report;
- `finding` - normalized scanner finding;
- `stage_result` - intermediate result from `heuristic`, `ml` or `llm`;
- `final_decision` - final verdict for a finding, including manual decisions.

The schema is defined in `init.sql` and is applied automatically when the `postgres` container is created.

Default connection parameters:

- host: `localhost`;
- port: `5433`;
- database: `mws_ai`;
- user: `mws`;
- password: `mws`.

If values are changed in `dev/compose/.env`, use the updated `HOST_DB_PORT`, `DB_NAME`, `DB_USER` and `DB_PASSWORD`.
