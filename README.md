# dbt & Airflow Config Viewer for VS Code

Inspect `dbt_project.yml`, `sources.yml`, `schema.yml`, `profiles.yml` and `airflow.cfg` in VS Code without running dbt Core, connecting to a warehouse, starting Airflow or making any network requests. Data pipeline configs frequently hide untested models, missing source freshness SLAs, plaintext warehouse passwords, exposed Airflow Fernet keys or `SequentialExecutor` with SQLite left over from local testing. This extension parses dbt and Airflow configuration files statically in plain JavaScript with zero cloud calls.

![dbt & Airflow Config Viewer showing models and sources coverage matrix, materialization and target summary, and secret hygiene findings](images/screenshot.png)

## What it opens

- `dbt_project.yml` and `dbt_project.yaml` project manifests (`profile`, `require-dbt-version`, model materialization rules).
- `schema.yml`, `schema.yaml`, `sources.yml` and `sources.yaml` definitions (models, source tables, column counts, data tests and freshness SLAs).
- `profiles.yml` and `profiles.yaml` connection targets (adapter type, threads, database/schema and secret reference checks).
- `airflow.cfg` INI files (`[core]`, `[database]`, `[webserver]`, `[api]` executor, metadata DB, Fernet key and auth settings).
- Any matching file via the Command Palette or Explorer context menu (Open in dbt & Airflow Config Viewer).
- Nothing to install, no dbt or Airflow CLI invoked, no cloud or network calls.

## The free part

- Config summary bar: shows format (`dbt Project Config`, `dbt Sources & Schema`, `dbt Profiles Config` or `Airflow Config (INI)`), line count, entry count, coverage rows, targets, security checks and static findings.
- Entries table: lists every model, source table, target, materialization or Airflow setting with scope, value summary, posture and finding status.
- Coverage Matrix view: maps every dbt model and source table to column count, data test count and freshness SLA coverage.
- Materializations & Targets view: summarizes dbt `+materialized` paths, profile adapter targets and Airflow executor/parallelism settings.
- Secret & Hygiene Audit view: flags hardcoded warehouse passwords, plaintext Airflow Fernet or webserver keys, untested models, missing source freshness SLAs and `SequentialExecutor` or SQLite metadata settings.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown models/sources test coverage, materialization target and secret hygiene audit for one config file or a folder, compare two dbt or Airflow configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Production analytics repos accumulate hundreds of lines across `schema.yml`, `sources.yml`, `profiles.yml` and `airflow.cfg`, making it easy to miss an untested mart model or a hardcoded credential. A local visual inspector puts test coverage, materialization targets and secret hygiene on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-dbt-airflow-dag-viewer/](https://vscode.zovo.one/extensions/zovo-dbt-airflow-dag-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
