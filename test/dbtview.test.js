'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  detectFormat,
  parseDbtAirflowConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/dbtview');
const { DbtAirflowViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLES = path.join(__dirname, '..', 'samples');

describe('dbt & Airflow config parser', () => {
  it('detects dbt_project.yml, schema.yml, profiles.yml and airflow.cfg formats accurately', () => {
    assert.equal(detectFormat('name: shop\nprofile: prod\n', 'dbt_project.yml'), 'dbt Project Config');
    assert.equal(detectFormat('version: 2\nmodels:\n  - name: orders\n', 'schema.yml'), 'dbt Sources & Schema');
    assert.equal(detectFormat('analytics:\n  target: dev\n  outputs:\n', 'profiles.yml'), 'dbt Profiles Config');
    assert.equal(detectFormat('[core]\nexecutor = LocalExecutor\n', 'airflow.cfg'), 'Airflow Config (INI)');
  });

  it('parses sample dbt_project.yml with materializations and missing require-dbt-version', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'dbt_project.yml'));
    const parsed = parseDbtAirflowConfig(buf, 'dbt_project.yml');
    assert.equal(parsed.meta.format, 'dbt Project Config');
    assert.equal(parsed.targetItems.length, 3);
    assert.ok(parsed.findings.some((f) => f.rule === 'DBT-UNPINNED-REQUIRE-VERSION'));
  });

  it('parses sample schema.yml and flags untested model and missing source freshness', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'schema.yml'));
    const parsed = parseDbtAirflowConfig(buf, 'schema.yml');
    assert.equal(parsed.meta.format, 'dbt Sources & Schema');
    assert.equal(parsed.coverageItems.length, 4);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('DBT-UNTESTED-MODEL'));
    assert.ok(rules.has('DBT-NO-FRESHNESS'));
  });

  it('parses sample profiles.yml and flags hardcoded password while allowing env_var', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'profiles.yml'));
    const parsed = parseDbtAirflowConfig(buf, 'profiles.yml');
    assert.equal(parsed.meta.format, 'dbt Profiles Config');
    assert.equal(parsed.targetItems.length, 2);
    const errs = parsed.findings.filter((f) => f.rule === 'DBT-HARDCODED-SECRET');
    assert.equal(errs.length, 1);
    assert.ok(errs[0].target.includes('prod'));
  });

  it('parses sample airflow.cfg and flags hardcoded secrets, SequentialExecutor, SQLite and load_examples', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'airflow.cfg'));
    const parsed = parseDbtAirflowConfig(buf, 'airflow.cfg');
    assert.equal(parsed.meta.format, 'Airflow Config (INI)');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('AIRFLOW-HARDCODED-SECRET'));
    assert.ok(rules.has('AIRFLOW-SEQUENTIAL-EXECUTOR'));
    assert.ok(rules.has('AIRFLOW-SQLITE-DB'));
    assert.ok(rules.has('AIRFLOW-LOAD-EXAMPLES'));
    assert.ok(rules.has('AIRFLOW-UNSAFE-AUTH'));
  });

  it('filters and paginates via DbtAirflowViewModel and generates audit/diff/inventory exports', () => {
    const p1 = parseDbtAirflowConfig(fs.readFileSync(path.join(SAMPLES, 'profiles.yml')), 'profiles.yml');
    const p2 = parseDbtAirflowConfig(fs.readFileSync(path.join(SAMPLES, 'airflow.cfg')), 'airflow.cfg');
    const vm = new DbtAirflowViewModel(p1, 'profiles.yml', 512);
    assert.equal(vm.totalCount(), p1.rows.length);
    assert.ok(vm.setFilter({ kind: 'findings', text: 'password' }) >= 1);
    assert.ok(vm.detail(1).name);

    const audit = buildAuditMarkdown([{ fileName: 'profiles.yml', parsed: p1 }]);
    assert.ok(audit.includes('# dbt & Airflow Pipeline Hygiene Audit'));

    const diff = buildDiffMarkdown('profiles.yml', p1, 'airflow.cfg', p2);
    assert.ok(diff.includes('## Added Entries'));

    const csv = buildInventoryCsv(p1);
    assert.ok(csv.startsWith('line,format,category,scope,name,value,security,risk,errors,warnings'));
    const md = buildInventoryMarkdown(p1, 'profiles.yml');
    assert.ok(md.includes('# dbt & Airflow Inventory: profiles.yml'));
  });

  it('builds strict CSP HTML without unsafe-inline', () => {
    const header = csp('vscode-resource:', 'abc123');
    assert.ok(header.includes("default-src 'none'"));
    assert.ok(!header.includes('unsafe-inline'));
    const html = editorHtml({ cspSource: 'vscode-resource:', script: 'v.js', styleUri: 'v.css', title: 'dbt_project.yml', nonce: 'abc123' });
    assert.ok(html.includes('nonce="abc123"'));
  });
});
