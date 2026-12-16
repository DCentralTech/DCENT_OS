/// <reference types="cypress" />

function seedStandard(win: Window) {
  win.localStorage.clear();
  win.localStorage.setItem('dcentos-settings', JSON.stringify({
    setupComplete: true,
    mode: 'standard',
    minerName: 'Header Miner',
  }));
}

function stubPagePayloads() {
  cy.intercept('GET', '/api/autotuner/visibility', {
    runtime: { available: false, phase: 'idle', source: 'mock', stale: false, age_s: 0 },
    telemetry: { recording: false, run_count: 0 },
    simulation: { available: false },
    saved_profiles: { available: false, expected_chains: 0, reason: 'mock empty', entries: [] },
    rollback: { available: false, reason: 'mock empty', backup_profiles: [] },
    control_actions: false,
    hardware_writes: false,
    source: 'mock',
    limitations: [],
  });
  cy.intercept('GET', '/api/history/audit*', { events: [] });
  cy.intercept('GET', '/api/diagnostics/logs/manifest', { statusCode: 404, body: {} });
  cy.intercept('GET', '/api/system/boot_timeline', { canonical: [], observed: [] });
  cy.intercept('GET', '/api/diagnostics/failure_modes', { count: 0, modes: [] });
  cy.intercept('GET', '/api/diagnostics/shares/local_rejects*', { rejects: [] });
  cy.intercept('GET', '/api/hardware/pic_info', { variants: [] });
  cy.intercept('GET', '/api/hardware/psu_catalog', { count: 0, models: [] });
  cy.intercept('GET', '/api/cgminer/catalog', { count: 0, commands: [] });
  cy.intercept('GET', '/api/re/catalog/index', { catalogs: [] });
  cy.intercept('GET', '/api/diagnostics/recovery_actions', {
    actions: [],
    uninstall_steps: [],
    note: 'mock empty',
  });
}

const routes: Array<[route: string, title: string]> = [
  ['dashboard', 'Dashboard'],
  ['pools', 'Pools And Shares'],
  ['earnings', 'Profitability'],
  ['temperature', 'Thermals And Cooling'],
  ['tuning', 'Tuning'],
  ['logs', 'Logs And Events'],
  ['evidence', 'Proof And Catalog Evidence'],
  ['settings', 'Settings'],
  ['energy', 'Energy Tools'],
  ['integrations', 'Integrations'],
  ['fleet', 'Fleet View'],
  ['offgrid', 'Off-Grid'],
  ['profiles', 'Silicon Profiles'],
  ['system', 'System'],
  ['autotuner', 'Autotuner'],
];

describe('Standard page headers', () => {
  it('keeps thermals visible when a daemon returns partial chain history', () => {
    cy.intercept('GET', '/api/metrics/chain-history?window=*', {
      profile: 'dcentos.chain-history/v1',
      chains: [],
    }).as('partialChainHistory');
    cy.intercept('GET', '/api/mining/chain/presence', { body: {} }).as('partialChainPresence');
    cy.visit('/#/temperature', { onBeforeLoad: seedStandard });
    cy.wait('@partialChainHistory');
    cy.wait('@partialChainPresence');
    cy.get('.standard-page-header h1').should('be.visible').and('have.text', 'Thermals And Cooling');
    cy.contains('The dashboard hit a snag').should('not.exist');
  });

  it('refreshes the dashboard using the miner status endpoint', () => {
    cy.visit('/#/dashboard', { onBeforeLoad: seedStandard });
    cy.get('.topbar .chip[title="Mining"]').should('be.visible');

    cy.intercept('GET', '/api/status', {
      delay: 400,
      body: {
        hashrate_ghs: 0,
        hashrate_5s_ghs: 0,
        accepted: 1,
        rejected: 0,
        uptime_s: 123,
        chains: [],
        fans: { pwm: 0, rpm: 0 },
        pool: { status: 'disconnected' },
      },
    }).as('manualStatusRefresh');

    const refresh = 'button[aria-label="Refresh miner status now"]';
    cy.get(refresh).click();
    cy.get(refresh).should('be.disabled').and('have.attr', 'aria-busy', 'true');
    cy.wait('@manualStatusRefresh');
    cy.get(refresh).should('be.enabled');
    cy.get('.topbar .chip[title="Standby"]').should('be.visible');
  });

  routes.forEach(([route, title]) => {
    it(`renders one semantic header on #/${route}`, () => {
      stubPagePayloads();
      cy.visit(`/#/${route}`, { onBeforeLoad: seedStandard });

      cy.get('.standard-page-header h1')
        .should('have.length', 1)
        .and('be.visible')
        .and('have.text', title);
      cy.get('.standard-page-header .cp-status-pill').should('be.visible');
      cy.get('.standard-page-scroll h1').should('have.length', 1);
    });
  });
});
