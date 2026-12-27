/** Every page names itself and the product in the browser tab, in the selected language. */
import { act, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { mockCaseOf } from '../src/features/cases/mocks';
import { weekRange } from '../src/features/reports/weeks';
import { titlesIn } from '../src/features/rules/titles';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';

function firstAlert() {
  const alert = mockDb().alerts[0];
  if (!alert) throw new Error('fixture missing');
  return alert;
}

function firstRule() {
  const rule = mockDb().rules[0];
  if (!rule) throw new Error('fixture missing');
  return rule;
}

function openCase() {
  const db = mockDb();
  const found = db.alerts.map(({ id }) => mockCaseOf(db, id)).find((one) => one?.state === 'open');
  if (!found) throw new Error('fixture missing');
  return found;
}

const cases: Array<{ name: string; path: () => string; en: () => string; es: () => string }> = [
  {
    name: 'overview',
    path: () => '/',
    en: () => 'Overview · Ámbar',
    es: () => 'Resumen · Ámbar',
  },
  {
    name: 'risk',
    path: () => '/risk',
    en: () => 'Risk · Ámbar',
    es: () => 'Riesgo · Ámbar',
  },
  {
    name: 'one host',
    path: () => '/risk/host/db-01',
    en: () => 'db-01 · Ámbar',
    es: () => 'db-01 · Ámbar',
  },
  {
    name: 'alerts',
    path: () => '/alerts',
    en: () => 'Alerts · Ámbar',
    es: () => 'Alertas · Ámbar',
  },
  {
    name: 'alert',
    path: () => `/alerts/${firstAlert().id}`,
    en: () => `${firstAlert().ruleTitle} · Ámbar`,
    es: () => `${firstAlert().ruleTitle} · Ámbar`,
  },
  {
    name: 'cases',
    path: () => '/cases',
    en: () => 'Cases · Ámbar',
    es: () => 'Casos · Ámbar',
  },
  {
    name: 'a case',
    path: () => `/cases/${openCase().id}`,
    en: () => `Case ${openCase().number}: ${openCase().title} · Ámbar`,
    es: () => `Caso ${openCase().number}: ${openCase().title} · Ámbar`,
  },
  {
    name: 'the report of a case',
    path: () => `/cases/${openCase().id}/report`,
    en: () => `Report of case ${openCase().number} · Ámbar`,
    es: () => `Informe del caso ${openCase().number} · Ámbar`,
  },
  {
    name: 'the summary of a week',
    path: () => '/reports?week=2026-12-14',
    en: () => `Week of ${weekRange('2026-12-14', 'en-US')} · Ámbar`,
    es: () => `Semana del ${weekRange('2026-12-14', 'es-419')} · Ámbar`,
  },
  {
    name: 'events',
    path: () => '/events',
    en: () => 'Events · Ámbar',
    es: () => 'Eventos · Ámbar',
  },
  {
    name: 'ATT&CK',
    path: () => '/attack',
    en: () => 'ATT&CK · Ámbar',
    es: () => 'ATT&CK · Ámbar',
  },
  {
    name: 'rules',
    path: () => '/rules',
    en: () => 'Rules · Ámbar',
    es: () => 'Reglas · Ámbar',
  },
  {
    name: 'rule',
    path: () => `/rules/${firstRule().id}`,
    en: () => `${firstRule().title} · Ámbar`,
    es: () => `${titlesIn('es').ofRule(firstRule())} · Ámbar`,
  },
  {
    name: 'new rule',
    path: () => '/rules/new',
    en: () => 'New rule · Ámbar',
    es: () => 'Nueva regla · Ámbar',
  },
  {
    name: 'rule to change',
    path: () => `/rules/${firstRule().id}/edit`,
    en: () => 'Change the rule · Ámbar',
    es: () => 'Cambiar la regla · Ámbar',
  },
  {
    name: 'exceptions',
    path: () => '/exceptions',
    en: () => 'Exceptions · Ámbar',
    es: () => 'Excepciones · Ámbar',
  },
  {
    name: 'ingest',
    path: () => '/ingest',
    en: () => 'Ingest · Ámbar',
    es: () => 'Ingesta · Ámbar',
  },
  {
    name: 'hosts',
    path: () => '/hosts',
    en: () => 'Hosts · Ámbar',
    es: () => 'Hosts · Ámbar',
  },
  {
    name: 'connectors',
    path: () => '/connectors',
    en: () => 'Connectors · Ámbar',
    es: () => 'Conectores · Ámbar',
  },
  {
    name: 'threat lists',
    path: () => '/threats',
    en: () => 'Threat lists · Ámbar',
    es: () => 'Listas de amenazas · Ámbar',
  },
  {
    name: 'notifications',
    path: () => '/notifications',
    en: () => 'Notifications · Ámbar',
    es: () => 'Notificaciones · Ámbar',
  },
  {
    name: 'actions',
    path: () => '/actions',
    en: () => 'Actions · Ámbar',
    es: () => 'Acciones · Ámbar',
  },
  {
    name: 'health',
    path: () => '/health',
    en: () => 'Health · Ámbar',
    es: () => 'Estado · Ámbar',
  },
  {
    name: 'security',
    path: () => '/security',
    en: () => 'Security · Ámbar',
    es: () => 'Seguridad · Ámbar',
  },
  {
    name: 'unknown',
    path: () => '/no-such-page',
    en: () => 'Page not found · Ámbar',
    es: () => 'Página no encontrada · Ámbar',
  },
  {
    name: 'missing alert',
    path: () => '/alerts/01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    en: () => 'Alert not found · Ámbar',
    es: () => 'Alerta no encontrada · Ámbar',
  },
];

describe('browser tab titles', () => {
  for (const language of ['en', 'es'] as const) {
    it.each(cases)(`names the $name page in ${language}`, async (page) => {
      document.title = 'Ámbar';
      renderApp({ path: page.path(), language });
      // The first page also loads its lazy chunk, which can take a moment in jsdom.
      await waitFor(() => expect(document.title).toBe(page[language]()), { timeout: 20_000 });
    });
  }

  it('names the sign-in page', async () => {
    renderApp({ path: '/login', language: 'es', auth: 'signed-out' });
    await waitFor(() => expect(document.title).toBe('Iniciar sesión · Ámbar'));
  });

  it('follows a language switch', async () => {
    const { i18n } = renderApp({ path: '/alerts', language: 'en' });
    await waitFor(() => expect(document.title).toBe('Alerts · Ámbar'));
    await act(() => i18n.changeLanguage('es'));
    await waitFor(() => expect(document.title).toBe('Alertas · Ámbar'));
    expect(screen.getByRole('heading', { level: 1, name: 'Alertas' })).toBeInTheDocument();
  });
});
