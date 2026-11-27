'use strict';
module.exports = {
  prefix: 'zovoDbtview',
  triesKey: 'zovoDbtview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDbtAirflowConfig', title: 'Audit dbt & Airflow config hygiene', command: 'zovoDbtview.auditDbtAirflowConfig' },
    { id: 'diffDbtAirflowConfigs', title: 'Compare two dbt or Airflow configs', command: 'zovoDbtview.diffDbtAirflowConfigs' },
    { id: 'exportDbtAirflowInventory', title: 'Export data pipeline config inventory', command: 'zovoDbtview.exportDbtAirflowInventory' },
  ],
};
