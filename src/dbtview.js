'use strict';
// Offline parser and static auditor for dbt_project.yml, sources.yml, schema.yml, profiles.yml and airflow.cfg.
// Zero cloud calls, zero CLI execution, plain JavaScript only.

function detectFormat(text, fileName = '') {
  const base = String(fileName || '').toLowerCase();
  if (base.endsWith('.cfg') || base === 'airflow.cfg' || /^\s*\[core\]/m.test(text) || /^\s*\[webserver\]/m.test(text)) {
    return 'Airflow Config (INI)';
  }
  if (/profiles\.ya?ml$/.test(base) || (/^\s*outputs:\s*$/m.test(text) && /^\s*target:\s*/m.test(text))) {
    return 'dbt Profiles Config';
  }
  if (/sources\.ya?ml$/.test(base) || /^\s*sources:\s*$/m.test(text)) {
    return 'dbt Sources & Schema';
  }
  if (/schema\.ya?ml$/.test(base) || (/^\s*models:\s*$/m.test(text) && /^\s*-\s+name:/m.test(text))) {
    return 'dbt Sources & Schema';
  }
  if (/dbt_project\.ya?ml$/.test(base) || /^\s*profile:\s*/m.test(text) || /^\s*model-paths:\s*/m.test(text)) {
    return 'dbt Project Config';
  }
  return 'dbt / Airflow Config';
}

function stripQuotes(s) {
  const t = String(s == null ? '' : s).trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function isEnvRef(val) {
  const v = String(val || '').trim();
  if (!v) return true;
  if (/env_var\s*\(/i.test(v)) return true;
  if (/\$\{[^}]+\}/.test(v)) return true;
  if (/\{\{[^}]+\}\}/.test(v)) return true;
  if (/^<\s*[A-Z0-9_ -]+\s*>$/.test(v)) return true;
  if (/^(changeme|replace_me|your_|example|placeholder|none|null|~|""|'')$/i.test(v)) return true;
  return false;
}

function maskSecret(val) {
  const s = String(val || '');
  if (s.length <= 6) return '***';
  return `${s.slice(0, 3)}***${s.slice(-2)}`;
}

function makeFinding(severity, category, rule, line, target, message) {
  return { severity, category, rule, line, target, message };
}

function parseAirflowIni(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const rows = [];
  const coverageItems = [];
  const targetItems = [];
  const securityItems = [];
  const findings = [];

  let section = 'default';
  let sectionLine = 1;
  const secMap = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      sectionLine = lineNo;
      if (!secMap.has(section)) secMap.set(section, { line: lineNo, entries: [] });
      continue;
    }

    const kvMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\s*[:=]\s*(.*)$/);
    if (!kvMatch) continue;
    const key = kvMatch[1].trim();
    const val = stripQuotes(kvMatch[2].replace(/\s+[#;].*$/, '').trim());
    if (!secMap.has(section)) secMap.set(section, { line: sectionLine, entries: [] });
    secMap.get(section).entries.push({ key, val, line: lineNo, raw: trimmed });
  }

  let idx = 0;
  for (const [sec, data] of secMap.entries()) {
    for (const entry of data.entries) {
      idx += 1;
      const keyLow = entry.key.toLowerCase();
      const valLow = entry.val.toLowerCase();
      const rowFindings = [];
      let kind = 'pipeline';
      let displayVal = entry.val || '(empty)';
      let posture = 'ok';

      const secretKeys = /^(fernet_key|secret_key|jwt_secret|webserver_secret_key|smtp_password|result_backend|broker_url|sql_alchemy_conn)$/;
      if (secretKeys.test(keyLow)) {
        kind = 'security';
        const hasInlineCred = /:[^/@\s]{3,}@/.test(entry.val);
        const isSecretKey = /^(fernet_key|secret_key|jwt_secret|webserver_secret_key|smtp_password)$/.test(keyLow);
        if ((isSecretKey && entry.val && !isEnvRef(entry.val)) || (hasInlineCred && !isEnvRef(entry.val))) {
          displayVal = maskSecret(entry.val);
          posture = 'plaintext secret';
          const f = makeFinding(
            'error',
            'Secret Hygiene',
            'AIRFLOW-HARDCODED-SECRET',
            entry.line,
            `[${sec}] ${entry.key}`,
            `Hardcoded credential in [${sec}] ${entry.key}. Move to ${entry.key}_cmd or an environment variable.`,
          );
          rowFindings.push(f);
          findings.push(f);
          securityItems.push({ line: entry.line, target: `[${sec}] ${entry.key}`, check: 'Hardcoded secret', status: 'error', detail: f.message });
        } else {
          securityItems.push({ line: entry.line, target: `[${sec}] ${entry.key}`, check: 'Secret handling', status: 'ok', detail: 'Uses environment reference or empty placeholder.' });
        }
      }

      if (keyLow === 'executor') {
        kind = 'target';
        targetItems.push({ line: entry.line, name: `[${sec}] executor`, type: 'Airflow Executor', detail: entry.val, threads: 'n/a' });
        if (valLow === 'sequentialexecutor') {
          posture = 'single-task only';
          const f = makeFinding('warning', 'Execution Target', 'AIRFLOW-SEQUENTIAL-EXECUTOR', entry.line, `[${sec}] executor`, 'SequentialExecutor runs only one task at a time and blocks parallel DAG execution.');
          rowFindings.push(f);
          findings.push(f);
          securityItems.push({ line: entry.line, target: `[${sec}] executor`, check: 'Executor mode', status: 'warning', detail: f.message });
        }
      } else if (keyLow === 'sql_alchemy_conn' && valLow.startsWith('sqlite:')) {
        posture = 'sqlite backend';
        targetItems.push({ line: entry.line, name: `[${sec}] sql_alchemy_conn`, type: 'Metadata DB', detail: 'SQLite (local dev)', threads: '1' });
        const f = makeFinding('warning', 'Execution Target', 'AIRFLOW-SQLITE-DB', entry.line, `[${sec}] sql_alchemy_conn`, 'SQLite metadata database does not support parallel executors in production.');
        rowFindings.push(f);
        findings.push(f);
      } else if (keyLow === 'parallelism' || keyLow === 'max_active_tasks_per_dag' || keyLow === 'max_active_runs_per_dag' || keyLow === 'dags_folder') {
        kind = 'target';
        targetItems.push({ line: entry.line, name: `[${sec}] ${entry.key}`, type: 'Scheduler Setting', detail: entry.val, threads: keyLow === 'parallelism' ? entry.val : '-' });
        coverageItems.push({ line: entry.line, resource: `[${sec}] ${entry.key}`, kind: 'Airflow DAG Setting', columns: 0, tests: 0, status: 'configured', detail: entry.val });
      } else if ((keyLow === 'load_examples' || keyLow === 'expose_config') && valLow === 'true') {
        kind = 'security';
        posture = 'exposed in prod';
        const f = makeFinding('warning', 'Airflow Hygiene', 'AIRFLOW-LOAD-EXAMPLES', entry.line, `[${sec}] ${entry.key}`, `${entry.key} = True exposes sample DAGs or raw config in the Airflow UI.`);
        rowFindings.push(f);
        findings.push(f);
        securityItems.push({ line: entry.line, target: `[${sec}] ${entry.key}`, check: 'UI exposure', status: 'warning', detail: f.message });
      } else if ((keyLow === 'auth_backend' && valLow.includes('default')) || (keyLow === 'rbac' && valLow === 'false')) {
        kind = 'security';
        posture = 'weak auth';
        const f = makeFinding('warning', 'Airflow Hygiene', 'AIRFLOW-UNSAFE-AUTH', entry.line, `[${sec}] ${entry.key}`, `Permissive API/UI authentication setting (${entry.key} = ${entry.val}).`);
        rowFindings.push(f);
        findings.push(f);
        securityItems.push({ line: entry.line, target: `[${sec}] ${entry.key}`, check: 'API auth', status: 'warning', detail: f.message });
      } else if (keyLow.includes('dag') || keyLow.includes('schedule') || keyLow.includes('timeout')) {
        coverageItems.push({ line: entry.line, resource: `[${sec}] ${entry.key}`, kind: 'DAG Runtime', columns: 0, tests: 0, status: 'configured', detail: entry.val });
      }

      const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
      const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
      rows.push({
        index: idx,
        line: entry.line,
        name: entry.key,
        scope: `[${sec}]`,
        kind,
        value: displayVal,
        security: posture,
        badge: sec,
        risk: errorCount > 0 ? `${errorCount} error` : (warningCount > 0 ? `${warningCount} warning` : 'clean'),
        errorCount,
        warningCount,
        raw: entry.raw,
        findings: rowFindings,
        attrs: [
          { key: 'Section', value: `[${sec}]` },
          { key: 'Setting', value: entry.key },
          { key: 'Value', value: displayVal },
          { key: 'Line', value: String(entry.line) },
        ],
      });
    }
  }

  return { rows, coverageItems, targetItems, securityItems, findings };
}

function parseDbtYaml(text, format) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const rows = [];
  const coverageItems = [];
  const targetItems = [];
  const securityItems = [];
  const findings = [];

  let idx = 0;
  let hasRequireVersion = false;
  let currentTop = '';
  let currentProfile = '';
  let currentTarget = '';
  let currentModel = null;
  let currentSource = null;
  let currentTable = null;
  let inTests = false;
  let inColumns = false;
  let inFreshness = false;
  let currentMatScope = '';

  const flushModel = () => {
    if (!currentModel) return;
    idx += 1;
    const rowFindings = [];
    const status = currentModel.tests > 0 ? 'covered' : 'untested';
    if (currentModel.tests === 0) {
      const f = makeFinding('warning', 'Test Coverage', 'DBT-UNTESTED-MODEL', currentModel.line, currentModel.name, `Model "${currentModel.name}" defines ${currentModel.columns} columns with 0 data tests.`);
      rowFindings.push(f);
      findings.push(f);
    }
    coverageItems.push({
      line: currentModel.line,
      resource: currentModel.name,
      kind: 'dbt Model',
      columns: currentModel.columns,
      tests: currentModel.tests,
      status,
      detail: currentModel.description || `${currentModel.columns} cols, ${currentModel.tests} tests`,
    });
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    rows.push({
      index: idx,
      line: currentModel.line,
      name: currentModel.name,
      scope: 'models',
      kind: 'coverage',
      value: `${currentModel.columns} cols · ${currentModel.tests} tests`,
      security: status,
      badge: 'model',
      risk: warningCount > 0 ? `${warningCount} warning` : 'clean',
      errorCount,
      warningCount,
      raw: currentModel.raw.join('\n'),
      findings: rowFindings,
      attrs: [
        { key: 'Model', value: currentModel.name },
        { key: 'Columns', value: String(currentModel.columns) },
        { key: 'Tests', value: String(currentModel.tests) },
        { key: 'Coverage', value: status },
      ],
    });
    currentModel = null;
  };

  const flushTable = () => {
    if (!currentTable) return;
    idx += 1;
    const rowFindings = [];
    const status = currentTable.tests > 0 ? 'covered' : 'untested';
    if (currentTable.tests === 0) {
      const f = makeFinding('warning', 'Test Coverage', 'DBT-UNTESTED-MODEL', currentTable.line, `${currentTable.source}.${currentTable.name}`, `Source table "${currentTable.source}.${currentTable.name}" has 0 data tests.`);
      rowFindings.push(f);
      findings.push(f);
    }
    if (!currentTable.hasFreshness) {
      const f = makeFinding('warning', 'Source SLA', 'DBT-NO-FRESHNESS', currentTable.line, `${currentTable.source}.${currentTable.name}`, `Source table "${currentTable.source}.${currentTable.name}" is missing a freshness SLA or loaded_at_field.`);
      rowFindings.push(f);
      findings.push(f);
    }
    coverageItems.push({
      line: currentTable.line,
      resource: `${currentTable.source}.${currentTable.name}`,
      kind: 'dbt Source Table',
      columns: currentTable.columns,
      tests: currentTable.tests,
      status,
      detail: currentTable.hasFreshness ? 'freshness SLA configured' : 'no freshness SLA',
    });
    const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
    rows.push({
      index: idx,
      line: currentTable.line,
      name: `${currentTable.source}.${currentTable.name}`,
      scope: 'sources',
      kind: 'coverage',
      value: `${currentTable.columns} cols · ${currentTable.tests} tests`,
      security: currentTable.hasFreshness ? 'freshness ok' : 'no freshness',
      badge: 'source',
      risk: warningCount > 0 ? `${warningCount} warning` : 'clean',
      errorCount,
      warningCount,
      raw: currentTable.raw.join('\n'),
      findings: rowFindings,
      attrs: [
        { key: 'Source', value: currentTable.source },
        { key: 'Table', value: currentTable.name },
        { key: 'Columns', value: String(currentTable.columns) },
        { key: 'Tests', value: String(currentTable.tests) },
        { key: 'Freshness SLA', value: currentTable.hasFreshness ? 'configured' : 'missing' },
      ],
    });
    currentTable = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.search(/\S/);
    const clean = trimmed.replace(/\s+#.*$/, '');

    // Top-level key
    if (indent === 0) {
      flushModel();
      flushTable();
      inTests = false;
      inColumns = false;
      inFreshness = false;
      const m = clean.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
      if (m) {
        const k = m[1];
        const v = stripQuotes(m[2]);
        currentTop = k;
        if (k === 'require-dbt-version') hasRequireVersion = true;
        if (format === 'dbt Profiles Config' && !v && k !== 'config') {
          currentProfile = k;
          currentTarget = '';
        }
        if (v && (k === 'name' || k === 'version' || k === 'profile' || k === 'require-dbt-version' || k === 'config-version')) {
          idx += 1;
          rows.push({
            index: idx,
            line: lineNo,
            name: k,
            scope: 'project',
            kind: 'pipeline',
            value: v,
            security: 'ok',
            badge: 'project',
            risk: 'clean',
            errorCount: 0,
            warningCount: 0,
            raw: trimmed,
            findings: [],
            attrs: [
              { key: 'Property', value: k },
              { key: 'Value', value: v },
              { key: 'Line', value: String(lineNo) },
            ],
          });
        }
      }
      continue;
    }

    // Check secret keys anywhere in YAML
    const kv = clean.match(/^-?\s*([A-Za-z0-9_+.-]+)\s*:\s*(.*)$/);
    if (kv) {
      const k = kv[1];
      const kLow = k.toLowerCase();
      const v = stripQuotes(kv[2]);

      if (/^(password|pass|token|private_key|secret|api_key|keyfile_json)$/.test(kLow) && v) {
        idx += 1;
        const rowFindings = [];
        const scopeLabel = currentTarget ? `${currentProfile}.${currentTarget}` : (currentTop || 'config');
        let displayVal = v;
        let posture = 'env_var';
        if (!isEnvRef(v)) {
          displayVal = maskSecret(v);
          posture = 'plaintext secret';
          const f = makeFinding(
            'error',
            'Secret Hygiene',
            'DBT-HARDCODED-SECRET',
            lineNo,
            `${scopeLabel}.${k}`,
            `Hardcoded ${k} in ${scopeLabel}. Replace with "{{ env_var('DBT_${k.toUpperCase()}') }}".`,
          );
          rowFindings.push(f);
          findings.push(f);
          securityItems.push({ line: lineNo, target: `${scopeLabel}.${k}`, check: 'Hardcoded secret', status: 'error', detail: f.message });
        } else {
          securityItems.push({ line: lineNo, target: `${scopeLabel}.${k}`, check: 'Secret handling', status: 'ok', detail: `Uses environment reference (${v}).` });
        }
        rows.push({
          index: idx,
          line: lineNo,
          name: k,
          scope: scopeLabel,
          kind: 'security',
          value: displayVal,
          security: posture,
          badge: 'secret',
          risk: rowFindings.length ? '1 error' : 'clean',
          errorCount: rowFindings.length,
          warningCount: 0,
          raw: trimmed,
          findings: rowFindings,
          attrs: [
            { key: 'Scope', value: scopeLabel },
            { key: 'Key', value: k },
            { key: 'Value', value: displayVal },
            { key: 'Status', value: posture },
          ],
        });
        continue;
      }

      // Profiles targets
      if (format === 'dbt Profiles Config') {
        if (indent === 4 && !v && k !== 'outputs') {
          currentTarget = k;
          targetItems.push({ line: lineNo, name: `${currentProfile}.${k}`, type: 'target', detail: 'profile target', threads: '-' });
        } else if (currentTarget && (kLow === 'type' || kLow === 'threads' || kLow === 'schema' || kLow === 'database' || kLow === 'host' || kLow === 'account')) {
          const last = targetItems[targetItems.length - 1];
          if (last && last.name === `${currentProfile}.${currentTarget}`) {
            if (kLow === 'type') last.type = v;
            else if (kLow === 'threads') last.threads = v;
            else last.detail = last.detail === 'profile target' ? `${k}=${v}` : `${last.detail}, ${k}=${v}`;
          }
          if (kLow === 'type') {
            idx += 1;
            rows.push({
              index: idx,
              line: lineNo,
              name: `${currentProfile}.${currentTarget}`,
              scope: 'profiles',
              kind: 'target',
              value: `adapter=${v}`,
              security: 'target',
              badge: 'target',
              risk: 'clean',
              errorCount: 0,
              warningCount: 0,
              raw: trimmed,
              findings: [],
              attrs: [
                { key: 'Profile', value: currentProfile },
                { key: 'Target', value: currentTarget },
                { key: 'Adapter', value: v },
              ],
            });
          }
        }
        continue;
      }

      // dbt_project.yml materializations
      if (format === 'dbt Project Config' && currentTop === 'models') {
        if (!v && !k.startsWith('+')) {
          currentMatScope = k;
        } else if (k === '+materialized' || k === 'materialized') {
          idx += 1;
          const scopeName = currentMatScope || 'models';
          targetItems.push({ line: lineNo, name: scopeName, type: `materialized: ${v}`, detail: `dbt_project.yml (${k})`, threads: '-' });
          rows.push({
            index: idx,
            line: lineNo,
            name: scopeName,
            scope: 'models',
            kind: 'target',
            value: `materialized: ${v}`,
            security: 'ok',
            badge: v,
            risk: 'clean',
            errorCount: 0,
            warningCount: 0,
            raw: trimmed,
            findings: [],
            attrs: [
              { key: 'Model Path', value: scopeName },
              { key: 'Materialization', value: v },
              { key: 'Line', value: String(lineNo) },
            ],
          });
        }
        continue;
      }

      // schema.yml models / sources.yml sources & tables
      if (currentTop === 'models') {
        if (clean.startsWith('- name:') && indent <= 2) {
          flushModel();
          currentModel = { name: v, line: lineNo, columns: 0, tests: 0, description: '', raw: [trimmed] };
          inColumns = false;
          inTests = false;
        } else if (currentModel) {
          currentModel.raw.push(trimmed);
          if (k === 'description' && !inColumns) currentModel.description = v;
          else if (k === 'columns') { inColumns = true; inTests = false; }
          else if (k === 'tests' || k === 'data_tests') { inTests = true; }
          else if (clean.startsWith('- name:') && inColumns) { currentModel.columns += 1; inTests = false; }
          else if (inTests && clean.startsWith('- ')) { currentModel.tests += 1; }
        }
        continue;
      }

      if (currentTop === 'sources') {
        if (clean.startsWith('- name:') && indent <= 2) {
          flushTable();
          currentSource = { name: v, hasFreshness: false };
          inColumns = false;
          inTests = false;
          inFreshness = false;
        } else if (clean.startsWith('- name:') && indent >= 4 && indent <= 6) {
          flushTable();
          currentTable = {
            source: currentSource ? currentSource.name : 'source',
            name: v,
            line: lineNo,
            columns: 0,
            tests: 0,
            hasFreshness: currentSource ? currentSource.hasFreshness : false,
            raw: [trimmed],
          };
          inColumns = false;
          inTests = false;
        } else if (currentTable) {
          currentTable.raw.push(trimmed);
          if (k === 'freshness' || k === 'loaded_at_field') { currentTable.hasFreshness = true; inFreshness = true; }
          else if (k === 'columns') { inColumns = true; inTests = false; }
          else if (k === 'tests' || k === 'data_tests') { inTests = true; }
          else if (clean.startsWith('- name:') && inColumns) { currentTable.columns += 1; inTests = false; }
          else if (inTests && clean.startsWith('- ')) { currentTable.tests += 1; }
        } else if (currentSource && (k === 'freshness' || k === 'loaded_at_field')) {
          currentSource.hasFreshness = true;
          inFreshness = true;
        }
        continue;
      }
    } else if (clean.startsWith('- ')) {
      if (currentModel && inTests) { currentModel.tests += 1; currentModel.raw.push(trimmed); }
      else if (currentTable && inTests) { currentTable.tests += 1; currentTable.raw.push(trimmed); }
    }
    void inFreshness;
  }

  flushModel();
  flushTable();

  if (format === 'dbt Project Config' && !hasRequireVersion) {
    const f = makeFinding('warning', 'Project Hygiene', 'DBT-UNPINNED-REQUIRE-VERSION', 1, 'dbt_project.yml', 'Missing require-dbt-version constraint; builds may drift across dbt Core upgrades.');
    findings.push(f);
    securityItems.push({ line: 1, target: 'dbt_project.yml', check: 'Version pin', status: 'warning', detail: f.message });
    idx += 1;
    rows.push({
      index: idx,
      line: 1,
      name: 'require-dbt-version',
      scope: 'project',
      kind: 'security',
      value: '(missing)',
      security: 'unpinned',
      badge: 'hygiene',
      risk: '1 warning',
      errorCount: 0,
      warningCount: 1,
      raw: 'require-dbt-version: [">=1.7.0", "<2.0.0"]',
      findings: [f],
      attrs: [
        { key: 'Check', value: 'require-dbt-version' },
        { key: 'Status', value: 'missing' },
      ],
    });
  }

  return { rows, coverageItems, targetItems, securityItems, findings };
}

function parseDbtAirflowConfig(bufOrText, fileName = '') {
  const text = Buffer.isBuffer(bufOrText) ? bufOrText.toString('utf8') : String(bufOrText || '');
  const format = detectFormat(text, fileName);
  const totalLines = text ? text.replace(/\r\n/g, '\n').split('\n').length : 0;
  const result = format === 'Airflow Config (INI)' ? parseAirflowIni(text) : parseDbtYaml(text, format);
  const findingErrors = result.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = result.findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName },
    totalLines,
    rows: result.rows,
    coverageItems: result.coverageItems,
    targetItems: result.targetItems,
    securityItems: result.securityItems,
    findings: result.findings,
    stats: {
      rowCount: result.rows.length,
      coverageCount: result.coverageItems.length,
      targetCount: result.targetItems.length,
      securityCount: result.securityItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const lines = ['# dbt & Airflow Pipeline Hygiene Audit', ''];
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName} (${parsed.meta.format})`, '');
    lines.push(`- Entries: ${parsed.stats.rowCount}`);
    lines.push(`- Coverage rows: ${parsed.stats.coverageCount}`);
    lines.push(`- Targets & materializations: ${parsed.stats.targetCount}`);
    lines.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`, '');
    if (parsed.findings.length) {
      lines.push('| Severity | Rule | Line | Target | Finding |');
      lines.push('| --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | ${f.rule} | ${f.line} | ${f.target} | ${f.message} |`);
      }
      lines.push('');
    }
  }
  return `${lines.join('\n')}\n`;
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [`${r.scope}:${r.name}`, r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [`${r.scope}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, r] of rightMap.entries()) {
    if (!leftMap.has(k)) added.push(r);
    else if (leftMap.get(k).value !== r.value) changed.push({ key: k, before: leftMap.get(k).value, after: r.value });
  }
  for (const [k, r] of leftMap.entries()) {
    if (!rightMap.has(k)) removed.push(r);
  }

  const lines = [
    `# dbt & Airflow Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Added Entries: ${added.length}`,
    `- Removed Entries: ${removed.length}`,
    `- Changed Values: ${changed.length}`,
    '',
    '## Added Entries',
    ...added.map((r) => `- \`${r.scope}:${r.name}\` = \`${r.value}\``),
    '',
    '## Removed Entries',
    ...removed.map((r) => `- \`${r.scope}:${r.name}\` = \`${r.value}\``),
    '',
    '## Changed Values',
    ...changed.map((c) => `- \`${c.key}\`: \`${c.before}\` -> \`${c.after}\``),
    '',
  ];
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'line,format,category,scope,name,value,security,risk,errors,warnings';
  const rows = parsed.rows.map((r) => [
    r.line,
    parsed.meta.format,
    r.kind,
    r.scope,
    r.name,
    r.value,
    r.security,
    r.risk,
    r.errorCount,
    r.warningCount,
  ].map(csvCell).join(','));
  return `${[header, ...rows].join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# dbt & Airflow Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Entries: ${parsed.stats.rowCount}`,
    `- Coverage Items: ${parsed.stats.coverageCount}`,
    `- Targets / Materializations: ${parsed.stats.targetCount}`,
    `- Errors: ${parsed.stats.findingErrors}, Warnings: ${parsed.stats.findingWarnings}`,
    '',
    '| Line | Scope | Entry | Value | Posture | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
    ...parsed.rows.map((r) => `| ${r.line} | ${r.scope} | ${r.name} | ${r.value} | ${r.security} | ${r.risk} |`),
    '',
  ];
  return lines.join('\n');
}

module.exports = {
  detectFormat,
  parseDbtAirflowConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
