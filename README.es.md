<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="packages/web/public/brand/ambar-lockup-on-dark.svg">
    <img alt="Ámbar" src="packages/web/public/brand/ambar-lockup-on-light.svg" width="260">
  </picture>
</h1>

[![CI](https://github.com/DavidRamPari/ambar-siem/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DavidRamPari/ambar-siem/actions/workflows/ci.yml) [![Versión](https://img.shields.io/github/v/release/DavidRamPari/ambar-siem?label=versi%C3%B3n&color=F0A83F)](https://github.com/DavidRamPari/ambar-siem/releases) [![Licencia: AGPL-3.0-only](https://img.shields.io/badge/licencia-AGPL--3.0--only-F0A83F)](LICENSE)

[English](README.md) | **Español**

Ámbar es un SIEM pequeño y de código abierto: ingiere logs de autenticación de Linux, el journal de systemd y Sysmon para Linux, los logs de acceso de nginx, Nginx Proxy Manager, Apache, Caddy y Traefik, el registro de eventos de Windows (Seguridad, Sysmon y PowerShell), syslog de firewalls FortiGate, routers MikroTik y otros equipos de red y, de forma experimental, el registro de auditoría de Microsoft 365, detecta ataques con 3,138 reglas Sigma y de correlación, y muestra cada alerta mapeada a MITRE ATT&CK con una guía de respuesta en español o en inglés. Corre en una computadora portátil con cuatro comandos, o puedes **[abrir la demo](https://davidrampari.github.io/ambar-siem/)**: el panel solo, con datos inventados, en tu navegador y sin instalar nada.

![El Resumen: alertas nuevas por severidad y las primeras que conviene revisar](docs/screenshots/overview.png)

![Demostración: el Resumen, la alerta crítica con su línea de tiempo y su guía de respuesta en español, la matriz ATT&CK y una alerta que llega en vivo](docs/screenshots/demo.gif)

<sub>Grabado en la versión 0.4 con los datos de demostración (48 s). Más capturas en [docs/screenshots](docs/screenshots).</sub>

## Qué es y qué no es

Ámbar es un proyecto de aprendizaje que implementa de punta a punta el núcleo de un SIEM: ingesta, normalización de eventos, detección con Sigma y correlación, clasificación de alertas, mapeo a ATT&CK y guías de respuesta bilingües. No compite con Wazuh, Elastic ni Splunk: no tiene agentes ni clústeres, y lee trece tipos de log. Lo que busca hacer bien es ser correcto, explicable y seguro frente a datos hostiles, y demostrarlo con pruebas.

Un solo comando lo instala en el servidor de una organización ([docs/INSTALL.es.md](docs/INSTALL.es.md)), pero ninguna lo usa todavía. Con eventos reales se comprobó en un laboratorio casero, durante siete días: dos máquinas y una cuenta de prueba de Microsoft 365 ([notas de la 0.2](docs/releases/0.2.0.md#checked-with-real-data)). Los demás números de aquí salen de eventos generados y de las muestras de SigmaHQ, y nadie de afuera ha revisado su seguridad.

El proyecto se llamó Centinela hasta diciembre de 2026, y el código todavía usa ese nombre por dentro: los paquetes, la configuración y la base de datos.

## Puntos destacados

**Un motor Sigma escrito desde cero.** Corre 3,061 de las 3,063 reglas de SigmaHQ incluidas en el repositorio, 461 de ellas sobre amenazas recientes, y las 75 reglas propias de Ámbar ([informe de reglas](docs/rules-report.md)): modificadores de valor desde `contains` hasta `windash`, `base64offset`, `re`, `cidr`, `fieldref` y comparaciones numéricas, la gramática completa de condiciones, el enrutamiento por `logsource` y todos los tipos de la especificación de correlaciones de Sigma 2.1.0: conteos, sumas, promedios, percentiles, secuencias, encadenamiento y ausencia, que es lo que dejó de pasar. No admite el modificador `expand`, las condiciones de agregación, `near` ni una cadena cuya primera parte no agrupa por los campos de la segunda, y marca como no soportada cualquier regla que los use. Las expresiones regulares de las reglas corren en un motor propio de Ámbar, en un tiempo que solo depende del largo del texto. Con un índice de literales y un prefiltro evalúa **68,787 eventos/s** en una mezcla de Linux y web y **17,382 eventos/s** en creación de procesos de Windows, donde cada evento pasa por 1,368 reglas (un solo hilo, máquina virtual en la nube con 2 vCPU Intel Xeon a 2.10 GHz, Node.js 22.24.0, medido el 28 de diciembre de 2026). Diseño, semántica y benchmark: [docs/DETECTION.md](docs/DETECTION.md) (en inglés).

**Meses de historia, y todo se encuentra al momento.** Los eventos se dividen por día y, cuando dices cuántos guardar, los días viejos salen solos, a archivos comprimidos si quieres poder traerlos de vuelta. Un millón de eventos ocupa 0.95 GB con sus índices. Un solo cuadro busca en todo lo que dice un evento (`user:root not ip:10.0.0.0/8`), y cualquier regla se puede correr sobre lo que ya está guardado. Con 31 millones de eventos en un contenedor con dos núcleos y 3 GB de memoria, en una laptop de 2019, buscar una palabra, un valor o una dirección tarda menos de una décima de segundo ([docs/CAPACITY.md](docs/CAPACITY.md), en inglés).

**Alertas que dicen por qué, y reglas que puedes cambiar.** Una alerta muestra lo que busca su regla junto a lo que dice el evento, de quién trata y qué hacer. Una página suma las alertas abiertas de cada host, usuario y dirección, para saber dónde mirar primero. Lo que es normal en tu red es una excepción, con un motivo, un autor y una fecha de fin. En el panel se pueden escribir reglas y probarlas con los últimos días antes de encenderlas, cada evento se compara con listas de direcciones, nombres y archivos peligrosos, y la página de ATT&CK dice qué reglas no tienen logs que mirar y qué conectar para ellas.

**Desde la primera alerta hasta cómo terminó.** Cada persona tiene una cuenta con un rol, y entra con contraseña y segundo factor, con una llave de acceso (passkey) o con la cuenta de Google o de Microsoft de la organización. Las alertas de un mismo ataque van juntas en un caso, con quién lo lleva, qué queda por hacer y una sola línea de tiempo de lo que pasó y lo que se hizo. Ámbar avisa por correo, Slack, Teams, Telegram o un webhook firmado cuando hay algo que ver. Le pide a un firewall que bloquee una dirección solo después de que una persona lo aprueba, y hace un informe del caso que se puede imprimir para quien nunca abre el panel.

**Se cuida solo.** Un solo comando lo instala con HTTPS. Cada noche saca una copia y la trae de vuelta en otra base de datos, para saber que es buena. Los eventos nunca llenan el disco, y una página dice qué no funciona y qué hacer. El registro de auditoría está en una cadena de sellos cuya clave no está en la base de datos, así que se nota si alguien cambia o quita una entrada a mano.

**Calidad de detección medida contra la verdad de referencia.** Un generador con semilla escribe tres días de logs de una empresa ficticia con 24 escenarios de ataque etiquetados (fuerza bruta, password spraying, inyección SQL, sondeos de Log4Shell, una webshell, PowerShell codificado, LOLBins, volcado de credenciales y más). La prueba de punta a punta y `npm run demo` detectan **24/24 escenarios**, y el tráfico de fondo no genera **ninguna alerta alta ni crítica**. Con las muestras de regresión de SigmaHQ: **479 de 493 eventos coinciden y pasan 457 de 457 archivos**. Cómo se mide: [docs/DETECTION.md](docs/DETECTION.md#how-detection-quality-is-measured).

**Un paquete de contenido bilingüe.** Todas las reglas de SigmaHQ incluidas salvo tres, y todas las de Ámbar, tienen una guía de investigación en español y en inglés (qué detecta, por qué importa, pasos de clasificación, falsos positivos, pasos de respuesta), que se muestra junto a la alerta con el aviso "Generada con IA. Revísala antes de usarla." Ninguna persona las ha revisado; un segundo programa leyó cada una de las de SigmaHQ junto a su regla y corrigió 760 ([lo que encontró](docs/decisions/guides-review.md), en inglés). Las guías traen eventos de prueba que el motor valida: **pasan 11,914 de 11,932 casos (99.8 %)** para 3,058 reglas de SigmaHQ ([informe](docs/content-pack-report.md)) y **239 de 239** para las reglas de Ámbar ([informe](content/centinela-report.md)); `npm test` los conserva como suite de regresión.

**Seguridad desde el diseño.** Las líneas de log las escriben las mismas personas que Ámbar vigila, así que el [modelo de amenazas](docs/THREAT_MODEL.md) trata cada campo como hostil:

- _Contenido de log hostil:_ se muestra solo como texto (una regla de lint prohíbe `dangerouslySetInnerHTML`), bajo una Content Security Policy estricta, y se guarda solo con SQL parametrizado.
- _ReDoS:_ las expresiones regulares de las reglas corren en un motor propio, en un tiempo que solo depende del largo del texto, recortado a 32,767 caracteres; las de los parsers están ancladas y sin cuantificadores anidados, y nunca se construye una expresión regular a partir del contenido de un log.
- _Fuerza bruta:_ contraseñas con argon2id, segundo factor y llaves de acceso (passkeys), 15 minutos de espera para la dirección que falla 5 veces como una cuenta o 20 como cualquiera, límites de solicitudes en el inicio de sesión y en la ingesta, y como máximo 4 verificaciones de contraseña simultáneas.
- _CSRF:_ un token de doble envío ligado a la sesión, más cookies `SameSite=Strict`.
- _Direcciones de cliente falsificadas:_ `X-Forwarded-For` solo se acepta de los proxies que indica `TRUST_PROXY`, y `TRUST_PROXY=true` se rechaza.

La guía para operadores es [docs/SECURITY.md](docs/SECURITY.md) (en inglés).

**Prácticas de ingeniería.** TypeScript en modo estricto con zod en cada frontera; más de 6,000 pruebas en más de 300 archivos (Vitest, Supertest contra un PostgreSQL real, React Testing Library); CI en cada pull request (lint, typecheck, migraciones, pruebas, build); y un registro de decisiones por cada sesión ([docs/decisions](docs/decisions)).

**Un dataset público.** El mismo generador cubrió todas las carpetas de reglas de SigmaHQ (`rules`, `rules-emerging-threats`, `rules-threat-hunting`, `rules-compliance` y `rules-placeholder`): [DavidRamPari/sigma-playbooks](https://github.com/DavidRamPari/sigma-playbooks) reúne guías bilingües para **3,784 de 3,804 reglas**; el motor de Ámbar comprobó sus eventos de prueba en todas las reglas que soporta, y **pasan 14,660 de 14,661 casos (99.9 %)**. El que falla reveló una regla de SigmaHQ que ningún evento puede activar; SigmaHQ incorporó el arreglo ([SigmaHQ/sigma#6546](https://github.com/SigmaHQ/sigma/pull/6546)).

**Reglas que nunca se activan, encontradas y corregidas en SigmaHQ.** Ese caso fallido llevó a `npm run rules:lint`, una revisión estática de condiciones Sigma que nunca pueden cumplirse: un `Image` exacto que no es una ruta completa, un `startswith` con el que ninguna ruta puede empezar, una ruta con el separador del otro sistema operativo, un `OriginalFileName` con una carpeta, y más ([cómo funciona](docs/DETECTION.md#rule-lint)). SigmaHQ incorporó los arreglos de este proyecto para ocho reglas ([#6546](https://github.com/SigmaHQ/sigma/pull/6546), [#6567](https://github.com/SigmaHQ/sigma/pull/6567), [#6577](https://github.com/SigmaHQ/sigma/pull/6577)), y las revisiones están propuestas como validador para la CI de SigmaHQ ([pySigma-validators-sigmaHQ#86](https://github.com/SigmaHQ/pySigma-validators-sigmaHQ/issues/86)). En la rama principal de SigmaHQ, cada hallazgo es una condición que no puede cumplirse. De las 22 reglas así que Ámbar había copiado en octubre, SigmaHQ ya corrigió 21, y la última tiene un filtro que se agregó a propósito; una [línea base](rules/lint-baseline.json) la registra, y `npm test` falla ante cualquier hallazgo nuevo.

## De una línea de log a una alerta en pantalla

```mermaid
%%{init: {"flowchart": {"rankSpacing": 32, "nodeSpacing": 28}}}%%
flowchart TB
  I["Líneas de log → POST /api/ingest (token bearer, límite de solicitudes)"]
  I --> P["Parser: un evento normalizado por línea"]
  P --> E[("PostgreSQL: eventos")]
  P --> S["Reglas Sigma: enrutamiento por logsource, prefiltro, evaluación"]
  S --> C["Correlación: ventanas en tiempo del evento"]
  S --> A["Receptor de alertas: deduplicación, supresión"]
  C --> A
  A --> DB[("PostgreSQL: alertas")]
  A -->|"flujo en vivo (SSE)"| UI["Panel en español e inglés"]
  DB -->|API REST| UI
  E -->|API REST| UI
```

El mismo pipeline atiende a `npm run ingest` (archivos) y a la carga de archivos del panel. Detalles: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) y [docs/DETECTION.md](docs/DETECTION.md) (en inglés).

## Inicio rápido

Esto es para probarlo en tu computadora, con datos inventados. Para ponerlo en una organización, con HTTPS y una cuenta para cada persona, un solo comando lo instala en un servidor Linux: [docs/INSTALL.es.md](docs/INSTALL.es.md). Cómo se usa desde entonces está en [docs/GUIDE.es.md](docs/GUIDE.es.md), y lo que un programa le puede pedir, en [docs/api](docs/api/README.md), en inglés.

Necesitas Node.js 22.22 o posterior ([`.nvmrc`](.nvmrc)) y Docker con Compose v2: Docker Desktop en macOS o en Windows (ejecuta los comandos en una terminal de WSL 2 con la integración de WSL de Docker Desktop activada), o Docker Engine en Linux. Los puertos 5432, 3000 y 8080 deben estar libres en 127.0.0.1.

```bash
git clone --branch stable https://github.com/DavidRamPari/ambar-siem.git && cd ambar-siem
npm ci                                 # instala los workspaces
docker compose up -d --build --wait    # PostgreSQL, API y panel; termina cuando están sanos
npm run demo                           # tres días de logs de demostración por el pipeline de detección
```

`npm run demo` termina así (desde un clon nuevo, 2026-12-28):

```text
  total: 204052 events, 0 rejected, 72 alerts created, 0 updated in 32.5 s (6273 events/s)
  alerts by level: critical 4, high 31, medium 28, low 7, informational 2
...
detected 24/24 scenarios

Open the dashboard: http://localhost:8080 (docker compose) or http://localhost:5173 (npm run dev).
The default view shows the last 24 hours; pick "Last 7 days" to see every scenario.
Sign in as admin / centinela-dev (development credentials).
```

Abre <http://localhost:8080> e inicia sesión como `admin` con la contraseña `centinela-dev`. El idioma del panel se cambia en la barra lateral (Preferencias). Los datos terminan en la hora actual: elige **Últimos 7 días** para ver todos los escenarios. `--wait` solo termina cuando PostgreSQL y el servidor están sanos (con las migraciones aplicadas), así que nada compite con el arranque de la base de datos.

- Si ejecutas la demostración otra vez, se niega a cargar una segunda copia. Para empezar de nuevo, borra la base de datos con `docker compose down -v` y repite los dos últimos comandos.
- Para ver qué encuentra en logs tuyos, abre **Ingesta** y suéltalos ahí: un `auth.log`, el log de accesos de un servidor web, también rotados y comprimidos, o el registro de eventos de un Windows (`.evtx`). En la máquina de donde salen no se instala nada.
- Para ver llegar una alerta en vivo, deja el panel abierto y envía doce inicios de sesión SSH fallidos seguidos de uno exitoso desde la misma dirección:

  ```bash
  ts=$(date -u +%Y-%m-%dT%H:%M:%S)
  { for i in $(seq 10 21); do
      echo "$ts.${i}0000+00:00 bastion-01 sshd[70$i]: Failed password for root from 203.0.113.201 port 510$i ssh2"
    done
    echo "$ts.990000+00:00 bastion-01 sshd[7099]: Accepted password for deploy from 203.0.113.201 port 51099 ssh2"
  } | curl -sS -X POST 'http://localhost:8080/api/ingest?source=linux_auth&host=bastion-01' \
        -H 'Authorization: Bearer dev-ingest-token-change-me' -H 'Content-Type: text/plain' --data-binary @-
  ```

  La respuesta indica `"alertsCreated":2`: la fuerza bruta (alta) y el inicio de sesión exitoso posterior (crítica) aparecen como notificaciones.

- Detén el entorno con `docker compose down`, que conserva los datos.
- Si un puerto está ocupado, define `POSTGRES_PORT`, `SERVER_PORT` o `WEB_PORT` en un archivo `.env` (copia [`.env.example`](.env.example)); si cambias el puerto de PostgreSQL, ajusta también `DATABASE_URL` para que `npm run demo` lo encuentre.

### Desarrollo

```bash
docker compose up -d --wait postgres   # solo PostgreSQL
npm run db:migrate
npm run dev                            # API en :3000 (modo watch), panel en http://localhost:5173
```

`VITE_USE_MOCKS=true npm run dev -w packages/web` levanta el panel con datos simulados, sin API ni base de datos.

| Script | Qué hace |
| --- | --- |
| `npm run dev` | servidor de la API y servidor de desarrollo de Vite juntos |
| `npm run build` | compila `shared` y luego `server`, `web`, `loggen` y `collector` |
| `npm test` | Vitest en todos los paquetes (necesita PostgreSQL) |
| `npm run lint` · `npm run typecheck` · `npm run format` | ESLint y revisión de Prettier · `tsc` en cada paquete · Prettier con escritura |
| `npm run db:migrate` | aplica las migraciones pendientes a `DATABASE_URL` |
| `npm run demo` | genera, ingiere y detecta el conjunto de demostración, y lo contrasta con la verdad de referencia |
| `npm run ingest -- --source <tipo> --host <nombre> --file <ruta>` | ingiere un archivo de log por el pipeline (`linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald`, `m365_audit`) |
| `npm run loggen -- [--small] [--seed n] [--out dir]` | escribe los logs de demostración y `ground-truth.json` (por defecto en `samples/`) |
| `npm run rules:report` · `npm run bench` | informe de carga de reglas ([docs/rules-report.md](docs/rules-report.md)) · benchmark del motor |
| `npm run content:validate` | pasa cada caso de prueba del paquete de contenido por el motor y escribe el informe |
| `npm run rules:lint [-- --rules-dir <ruta>]` | busca condiciones Sigma que nunca pueden cumplirse, en `rules/` o en cualquier carpeta de reglas Sigma ([docs/DETECTION.md](docs/DETECTION.md#rule-lint)) |
| `npm run rules:update` | trae la última versión de las reglas de SigmaHQ y dice qué cambió ([docs/DETECTION.md](docs/DETECTION.md#updating-the-sigmahq-rules)) |
| `npm run countries:update` | trae la base de datos gratuita de DB-IP, que dice en qué país está una dirección |
| `npm run capacity` | genera meses de eventos, los carga y mide la ingesta, el disco y las búsquedas ([docs/CAPACITY.md](docs/CAPACITY.md)) |
| `npm run soak -- --url <panel>` | le envía a un servidor que sea solo para esto lo que escriben muchos hosts, a su ritmo, y cuenta que no falte nada ([docs/CAPACITY.md](docs/CAPACITY.md#many-hosts-at-once-s48)) |
| `npm run demo:online -- --base /ruta/` | construye el panel como una página con datos inventados que no necesita servidor, como la demo en línea |
| `npm run hash-password` · `npm run audit` | hash argon2id de la contraseña de administrador · `npm audit --audit-level=high` |
| `npm run accounts -- <orden>` | las cuentas, desde el servidor, para cuando nadie puede entrar ([docs/SECURITY.md](docs/SECURITY.md#second-factor)) |

## Inicio de sesión, tokens y producción

**Inicio de sesión de desarrollo.** Fuera de producción, sin `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` ni `SESSION_SECRET`, el servidor usa la cuenta de desarrollo publicada `admin` / `centinela-dev` y lo advierte en su log. Para usar tu propia contraseña en local, ejecuta `npm run hash-password --silent`, escríbela dos veces y pega la línea que imprime en `.env`:

```bash
ADMIN_PASSWORD_HASH='$argon2id$v=19$m=65536,p=4,t=3$…'
```

Conserva las comillas simples: el hash contiene `$`, que la shell y Docker Compose expandirían. El comando nunca toma la contraseña de sus argumentos, exige al menos 12 caracteres y rechaza la contraseña de desarrollo.

**Cuentas.** Un administrador agrega una para cada persona en el panel, con un rol: solo lectura, analista o administrador. Cada quien puede activar un segundo factor en la suya, y `REQUIRE_SECOND_FACTOR` lo pide a los administradores o a todos ([docs/SECURITY.md](docs/SECURITY.md#accounts-and-roles)).

**Auditoría de dependencias.** `npm run audit` falla ante avisos de severidad alta o crítica (`npm audit --audit-level=high`).

**Tokens de ingesta.** Los agentes de envío de logs y los scripts mandan líneas a `POST /api/ingest` con un token bearer: `INGEST_TOKEN` del entorno, o tokens creados en la página Seguridad del panel (se muestran una sola vez, se guardan como SHA-256, se pueden revocar y muestran su último uso). Las líneas pueden ir como texto plano o NDJSON; `npm run ingest` transmite un archivo de cualquier tamaño.

```bash
curl -X POST 'http://localhost:8080/api/ingest?source=linux_auth&host=bastion-01' \
  -H "Authorization: Bearer $INGEST_TOKEN" -H 'Content-Type: text/plain' \
  --data-binary @/var/log/auth.log
```

**Rechazos en producción.** Con `NODE_ENV=production` el servidor se niega a arrancar, nombrando la variable pero nunca su valor, si falta `SESSION_SECRET` o no hay un primer administrador: ni `ADMIN_USERNAME` con `ADMIN_PASSWORD_HASH` ni un `SETUP_CODE` de 20 caracteres como mínimo; si el hash no es argon2id, es más débil que el mínimo de OWASP (19 MiB, 2 iteraciones) o acepta la contraseña de desarrollo; si `SESSION_SECRET` o `INGEST_TOKEN` tiene menos de 32 caracteres o es un valor de desarrollo, o si `METRICS_TOKEN` está y es más corto; o si `DATABASE_URL` usa la contraseña de la base de datos de desarrollo. `TRUST_PROXY=true` se rechaza en cualquier entorno. Todas las variables están documentadas en [`.env.example`](.env.example).

### Ejecutarlo en tu propio servidor

[docs/INSTALL.es.md](docs/INSTALL.es.md) hace todo esto con un solo comando. Lo que sigue es para quien lo hace de otra manera. El archivo de Compose de esta carpeta es para uso local: corre con secretos de desarrollo y publica cada puerto solo en 127.0.0.1. En un servidor:

1. Construye las dos imágenes (`docker build -f packages/server/Dockerfile .` y `docker build -f packages/web/Dockerfile .`) y ejecútalas junto a una base de datos PostgreSQL 16 propia. Aplica las migraciones con `node packages/server/dist/db/cli/migrate.js` en la imagen del servidor antes de arrancarlo (el archivo de Compose lo hace), y apunta el contenedor web al servidor con `API_UPSTREAM` (por defecto `http://server:3000`). Dale al servidor un init y una política de reinicio (`docker run --init --restart unless-stopped`): cuando una línea lo deja colgado termina él mismo, y hay que volver a arrancarlo.
2. Define `NODE_ENV=production`, `DATABASE_URL`, `ADMIN_USERNAME` y `ADMIN_PASSWORD_HASH` (con `npm run hash-password`), o `SETUP_CODE` en lugar de los dos, y `SESSION_SECRET` e `INGEST_TOKEN` con `openssl rand -hex 32`. Guárdalos en tu gestor de secretos, no en el repositorio.
3. Pon un terminador TLS delante del contenedor web, sirve el panel y `/api` desde un mismo origen (el nginx incluido hace de proxy de `/api`) y envía HSTS desde el terminador. Sobre HTTPS, y siempre con `NODE_ENV=production`, las cookies de sesión y de CSRF son cookies `__Host-` con `Secure`.
4. Define `TRUST_PROXY` con el número de proxies delante de la API (`1` solo para el nginx incluido) o con sus direcciones o subredes, para que los límites de solicitudes, el bloqueo de inicio de sesión y el registro de auditoría vean la IP real del cliente. Sin esa variable todas las solicitudes parecen venir del proxy, y un solo bloqueo deja fuera a todo el mundo.
5. Si quieres vistas previas de enlaces, construye la imagen web con `--build-arg VITE_PUBLIC_URL=https://tu.host`.

La guía completa, incluidas las cookies que se usan sobre HTTP plano en localhost, está en [docs/SECURITY.md](docs/SECURITY.md) (en inglés).

## Pruebas

```bash
docker compose up -d --wait postgres
npm run lint && npm run typecheck && npm run db:migrate && npm test && npm run build
```

`npm test` ejecuta más de 6,000 pruebas en más de 300 archivos de los cinco paquetes, en unos veinte minutos con dos núcleos; cada prueba de base de datos crea un esquema desechable. Cubren cada tipo de mensaje de los parsers, cada modificador y construcción de la gramática, las ventanas de correlación en sus límites, cada endpoint de la API con su validación y paginación, la autenticación (bloqueo, CSRF, los dos modos de cookies, un `401` en cada ruta protegida), las búsquedas y las reglas sobre la historia comparadas con una versión más simple de sí mismas sobre eventos al azar, los 24 escenarios de punta a punta, las muestras de regresión de SigmaHQ, los casos del paquete de contenido y el panel (paridad de claves de i18n, cadenas hostiles mostradas como texto, navegación con teclado, reglas de accesibilidad en cada página, contraste, la Content Security Policy). La CI ejecuta la misma secuencia en el runner de dos CPU de GitHub ([`ci.yml`](.github/workflows/ci.yml)).

## Hoja de ruta y limitaciones conocidas

Limitaciones conocidas, tomadas de los registros de decisiones de cada sesión:

- **Sigma:** no se admiten `expand` ni modificadores desconocidos, las condiciones de agregación, `near` ni una cadena cuya primera parte no agrupa por los campos de la segunda ([DETECTION.md](docs/DETECTION.md#not-supported)).
- **La ingesta de la demostración está limitada por la base de datos:** unos 6,300 eventos/s a través de PostgreSQL frente a 68,787 eventos/s del motor solo ([DETECTION.md](docs/DETECTION.md#benchmark)).
- **El historial de cargas** de la página Ingesta se guarda en cada navegador, en el almacenamiento local ([S3](docs/decisions/S3.md)).
- **Los contadores del Resumen** se detienen en "200+" alertas nuevas; un conteo exacto requiere cambiar la API ([S7b-15](docs/decisions/S7b.md)).
- **El ancho del eje de los gráficos** se estima a partir de la longitud de la etiqueta, no se mide ([S7b-15](docs/decisions/S7b.md)).
- **Los usuarios de Windows** aparecen sin su dominio en la tabla de alertas; la página de la alerta muestra `DOMINIO\nombre` ([S7b-15](docs/decisions/S7b.md)).
- **Un equipo Windows que escribe muchos eventos de golpe** puede perder algunos: por sus límites Fluent Bit lee como mucho unos 700 de Sysmon por segundo, una cifra calculada que nadie ha medido, y lo que no lee a tiempo se pierde ([SECURITY.md](docs/SECURITY.md#hosts-and-their-fluent-bit-configuration), en inglés).
- **Safari** en sí no se usó. El panel se usó en su motor, WebKitGTK 2.52, y en Firefox 162, los dos en Linux ([S71-01](docs/decisions/S71.md)).
- El estado de detección está en un solo proceso ([modelo de amenazas](docs/THREAT_MODEL.md#residual-risks)).

Próximos pasos: la [hoja de ruta](docs/ROADMAP.md) es el camino a la versión 1.0, y dice cómo va cada fase. Las dos primeras están cerradas: la ingesta real, con siete días de eventos reales en los que no faltó nada de lo que mandaron las dos máquinas ([notas de la 0.2](docs/releases/0.2.0.md)), y el almacenamiento y la búsqueda a escala, con tres meses de eventos generados de 35 hosts en una máquina pequeña ([notas de la 0.3](docs/releases/0.3.0.md)). La versión 0.4 trae lo que construyen las siguientes: una detección más fuerte, los casos y la respuesta, la instalación y su cuidado, y las formas de iniciar sesión ([notas de la 0.4](docs/releases/0.4.0.md)). Ninguna está cerrada, porque para eso hacen falta dos semanas en una red real y alguien de afuera que lo instale. Lo que no está construido es tener varias organizaciones en una sola instalación, y después viene una revisión que solo busque fallas.

## Guía del repositorio

| Ruta | Contenido |
| --- | --- |
| `packages/shared` | esquemas zod y tipos de eventos, alertas, reglas y la API HTTP; utilidades de ATT&CK |
| `packages/server` | API Express, parsers, pipeline de ingesta, motor de detección, migraciones |
| `packages/web` | panel en React (español e inglés) |
| `packages/loggen` | generador de datos de demostración con semilla y verdad de referencia |
| `packages/collector` | colector de syslog en su propio proceso: escucha por TLS, TCP y UDP, guarda en disco lo pendiente y lo reenvía a la API de ingesta ([configuración de ejemplo](packages/collector/collector.example.yml)) |
| `rules/` | reglas de SigmaHQ incluidas (`sigma/`) y reglas propias de Ámbar (`centinela/`, `correlation/`) |
| `content/` | guías de respuesta bilingües y casos de prueba por regla ([content/README.md](content/README.md)) |
| `data/mitre-attack/` | datos de referencia compactos de MITRE ATT&CK |
| `deploy/` | el instalador para una organización: su script, su archivo de Compose, el proxy y las copias ([docs/INSTALL.es.md](docs/INSTALL.es.md)) |
| `examples/` | un programa que bloquea una dirección cuando una persona lo aprueba, para empezar el tuyo desde ahí |
| `scripts/` | la demostración, las mediciones de capacidad y lo que escribe la referencia de la API |
| `docs/` | para usarlo: [instalación](docs/INSTALL.es.md) y [guía](docs/GUIDE.es.md) y, en inglés, [seguridad](docs/SECURITY.md), [API](docs/api/README.md) y [capacidad](docs/CAPACITY.md). Cómo está hecho, en inglés: [arquitectura](docs/ARCHITECTURE.md), [detección](docs/DETECTION.md), [modelo de amenazas](docs/THREAT_MODEL.md), [hoja de ruta](docs/ROADMAP.md), [plan de construcción](docs/PLAN.md), [decisiones](docs/DECISIONS.md) |
| `tools/content-pack/` | la herramienta en Python que generó el paquete de contenido |

## Créditos

- **SigmaHQ.** Las reglas de [`rules/sigma/`](rules/sigma) vienen de [SigmaHQ](https://github.com/SigmaHQ/sigma), en el commit que dice [su README](rules/sigma/README.md), bajo la [Detection Rule License 1.1](rules/sigma/LICENSE.Detection.Rules.md). Cada alerta, página de regla y guía de respuesta muestra el autor de la regla, un enlace a ella y la licencia. Las tres reglas sin guía están en [content/README.md](content/README.md#rules-without-content).
- **MITRE ATT&CK®.** Tácticas y técnicas de [mitre/cti](https://github.com/mitre/cti) (matriz Enterprise modificada el 2026-07-31). © The MITRE Corporation. Esta obra se reproduce y distribuye con el permiso de The MITRE Corporation.
- **Tipografías.** [Atkinson Hyperlegible Next y Atkinson Hyperlegible Mono](packages/web/src/assets/fonts) del Braille Institute, bajo la SIL Open Font License 1.1, alojadas en el propio servidor.
- **Guías de respuesta.** Todas las guías de [`content/`](content) se escribieron con IA, todas menos quince con [`tools/content-pack`](tools/content-pack), y llevan el aviso "Generada con IA. Revísala antes de usarla." en el panel y `"review": "unreviewed"` en su archivo hasta que una persona las revise.

## Contribuir

Se aceptan reportes de errores, parsers, reglas y traducciones: mira [CONTRIBUTING.md](CONTRIBUTING.md). Los aportes se reciben con un [acuerdo de contribución](CLA.md): conservas los derechos de autor de tu trabajo, y lo que se fusiona sigue siendo de código abierto.

## Licencia

Código: [GNU AGPL 3.0](LICENSE) (AGPL-3.0-only); los commits anteriores se publicaron con la licencia MIT. Reglas propias de Ámbar y sus guías: MIT. Reglas de Sigma incluidas: [DRL 1.1](rules/sigma/LICENSE.Detection.Rules.md). El material de terceros está en [NOTICE](NOTICE). El nombre Ámbar y su logo no entran en estas licencias: mira [TRADEMARKS.md](TRADEMARKS.md).
