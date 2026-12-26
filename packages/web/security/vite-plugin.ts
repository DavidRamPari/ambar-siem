/**
 * Applies `headers.ts` in Vite: `vite preview` sends the production headers; the dev server
 * sends the development policy and makes Vite put a nonce on the scripts and styles it
 * injects (`html.cspNonce`). Headers go on every response, 404s included, like nginx's
 * `always`. The nonce is random per dev-server process, so a page cannot guess it; the dev
 * server is a local tool, not a deployment.
 */
import { randomBytes } from 'node:crypto';
import type { Connect, Plugin } from 'vite';
import { developmentHeaders, policyInPage, productionHeaders } from './headers.js';

function setHeaders(headers: Readonly<Record<string, string>>): Connect.NextHandleFunction {
  return (_req, res, next) => {
    for (const [name, value] of Object.entries(headers)) res.setHeader(name, value);
    next();
  };
}

export function securityHeaders(): Plugin {
  const nonce = randomBytes(18).toString('base64url');
  let isDemo = false;
  return {
    name: 'centinela:security-headers',
    configResolved(config) {
      isDemo = config.command === 'build' && config.env.VITE_ONLINE_DEMO === 'true';
    },
    // A host of static files sends no headers, so the demo has its policy in the page.
    transformIndexHtml: () =>
      isDemo
        ? [
            {
              tag: 'meta',
              attrs: { 'http-equiv': 'Content-Security-Policy', content: policyInPage },
              injectTo: 'head-prepend',
            },
          ]
        : [],
    config(_config, { command, isPreview }) {
      return command === 'serve' && !isPreview ? { html: { cspNonce: nonce } } : undefined;
    },
    configureServer(server) {
      server.middlewares.use(setHeaders(developmentHeaders(nonce)));
    },
    configurePreviewServer(server) {
      server.middlewares.use(setHeaders(productionHeaders));
    },
  };
}
