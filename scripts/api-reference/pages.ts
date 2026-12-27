/** The OpenAPI document as pages for people: one for each part of the API, and the way in. */
import type { OpenApi, Operation, Shape } from './openapi.js';

const HOW = `# The API of Ámbar

Everything that the dashboard does goes through this API, so a program can do it too. It is JSON over HTTP, under \`/api\`.

These pages are made by \`npm run api:reference\` from the schemas with which the server checks each request, and in the tests each answer is held against them. For a program that reads it, the same is in [openapi.json](../openapi.json), in the OpenAPI 3.1 format. Until version 1.0 something may change from one version to another, and [its notes](../releases) say what.

## To send events

A machine sends with a token, which is made in Hosts, with the configuration of Fluent Bit, or in Security for anything else:

\`\`\`bash
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: text/plain' \\
  --data-binary @/var/log/auth.log 'https://ambar.example.org/api/ingest?source=linux_auth&host=web-01'
\`\`\`

It takes up to 24 MB each time, and none of a line is read past 4 MB. A \`200\` says in \`rejected\` how many of the lines are not events or did not fit, and why the first ones are not. A \`429\` or a \`503\` says in \`Retry-After\` when to send the same again, and then nothing is lost. Send it again too when there is no answer, and with a \`502\` or a \`504\`, which are of the proxy while Ámbar starts again: what had arrived is then stored twice, and counts twice for the rules that count. With a \`500\`, try some times and then put it aside, because it may be of those lines. Any other \`4xx\` is of the request or of its token, and sending it again as it is does not help.

## To ask, and to change something

A program has a key, which somebody makes in Your account. It begins with \`amb_\` and goes in each request:

\`\`\`bash
AMBAR=https://ambar.example.org
curl -H "Authorization: Bearer $AMBAR_KEY" "$AMBAR/api/alerts?status=new&level=high,critical"

curl -X PATCH -H "Authorization: Bearer $AMBAR_KEY" -H 'Content-Type: application/json' \\
  -d '{"status":"acknowledged","note":"Ticket 1042"}' \\
  "$AMBAR/api/alerts/01a2ac70-54c1-74c8-ad97-6280e5d8cb14"
\`\`\`

A key reads, or it also works with alerts, cases, rules and exceptions, and never does more than the account that made it. No key does what is for administrators, and these pages say of each thing whether a key can do it. It lasts a year at most: then a \`401\` says why it does not work any more. It can ask 300 times a minute (\`RATE_LIMIT_KEY_PER_MINUTE\`), and have four live streams at once.

The dashboard has a session instead, with two cookies: the second one goes back in the header \`X-CSRF-Token\` in every request that changes something. To know of each alert when it happens there is no need to ask: a destination of the kind webhook gets it, signed ([What is connected](what-is-connected.md)).

## What every answer has in common

- **Lists** come by pages. \`nextCursor\` goes in \`cursor\` to ask for the next one, and is null in the last one.
- **Times** are in UTC: \`2026-12-25T08:00:00.000Z\`. A time in a query may have any offset.
- **Errors** are \`application/problem+json\`: \`title\` and \`detail\` say what happened, and \`errors\` what is wrong with each field, by its \`path\`.

| | What it means |
| --- | --- |
| \`400\` | Something in the request is not right |
| \`401\` | Nobody is signed in, or the key or the token does not work |
| \`403\` | The role of the account or of the key is not enough, the token is not for that, or the header of the second cookie is missing |
| \`404\` | It is not there |
| \`409\` | It cannot be done as things are now; the \`path\` of the errors says why, in one word |
| \`413\`, \`415\` | The body is too long, or of a type that is not taken |
| \`422\` | A search took more than twenty seconds; \`detail\` says it, and \`errors\` what to do about it |
| \`429\` | Too many requests: \`Retry-After\` says when |
| \`500\` | Something went wrong in the server, and its log says what |
| \`503\` | The database cannot be used now, or there is too much to do: \`Retry-After\` says when |
`;

const SIGNED = `## What a webhook gets

Each request is signed as [Standard Webhooks](https://www.standardwebhooks.com/) says, and there are libraries for that in most languages. The key is shown once, when the webhook is made.

| Header | What it has |
| --- | --- |
| \`webhook-id\` | The same each time that the same thing is sent, so that nothing is done twice |
| \`webhook-timestamp\` | When it was sent, in seconds since 1970: one that is old is not of now |
| \`webhook-signature\` | \`v1,\` and the HMAC-SHA256, in base64, of the id, the time and the body, joined by dots |

With anything but a \`2xx\` it did not arrive: a notification is tried again later, and an action for about two minutes.
`;

const REF = '#/components/schemas/';
const WHO: Record<Operation['x-who'], string> = {
  viewer: 'whoever can look',
  analyst: 'analysts',
  admin: 'administrators',
  anybody: 'anybody, without signing in',
  account: 'whoever is signed in',
  token: 'a program, with its token',
};
const FORMATS: Record<string, string> = {
  uuid: 'UUID',
  guid: 'UUID',
  'date-time': 'time',
  date: 'day',
  email: 'e-mail address',
  ipv4: 'IPv4 address',
  ipv6: 'IPv6 address',
};

const fileOf = (area: string) =>
  `${area
    .normalize('NFD')
    .replace(/\p{Mn}/gu, '')
    .toLowerCase()
    .replaceAll(' ', '-')}.md`;
const anchorOf = (title: string) =>
  title
    .toLowerCase()
    .replace(/[^\w -]/g, '')
    .replaceAll(' ', '-');
/** In a cell of a table. */
const cell = (text: string) => text.replaceAll('|', '\\|').replaceAll('\n', ' ');
const list = (items: string[], last: string) =>
  items.length < 2
    ? items.join('')
    : `${items.slice(0, -1).join(', ')} ${last} ${items.at(-1) ?? ''}`;
const number = (value: number) => value.toLocaleString('en-US');

export function makePages(api: OpenApi): Map<string, string> {
  const { schemas } = api.components;
  /** On which page each shape is: that of the first part of the API that has it. */
  const pageOf = new Map<string, string>();
  const namesOf = (value: unknown) =>
    [...JSON.stringify(value).matchAll(/"#\/components\/schemas\/(\w+)"/g)].map(
      (one) => one[1] ?? '',
    );
  const claim = (names: string[], page: string): void => {
    for (const name of names) {
      if (pageOf.has(name)) continue;
      pageOf.set(name, page);
      claim(namesOf(schemas[name]), page);
    }
  };
  const operations = Object.entries(api.paths).flatMap(([path, methods]) =>
    Object.entries(methods).map(([method, operation]) => ({
      title: `${method.toUpperCase()} /api${path}`,
      operation,
    })),
  );
  const webhooks = Object.entries(api.webhooks).map(([name, { post }]) => ({ name, post }));
  for (const { name } of api.tags) {
    const own = operations.filter(({ operation }) => operation.tags.includes(name));
    const sent = webhooks.filter(({ post }) => post.tags.includes(name));
    claim(namesOf([own.map(({ operation }) => operation), sent]), fileOf(name));
  }

  /** What has fields has a place of its own; the rest is said where it is used. */
  const hasPlace = (shape: Shape): boolean =>
    shape.properties !== undefined ||
    [...(shape.anyOf ?? []), ...(shape.oneOf ?? []), ...(shape.allOf ?? [])].some(
      (one) => one.properties !== undefined,
    );

  /**
   * What a value can be, in words: one or more, any of which will do. A value that can have others
   * like it inside is any JSON.
   */
  function kindsOf(shape: Shape, page: string, inside: ReadonlySet<string>): string[] {
    if (shape.$ref !== undefined) {
      const name = shape.$ref.slice(REF.length);
      const target = schemas[name];
      if (target === undefined || inside.has(name)) return ['any JSON'];
      if (!hasPlace(target)) return kindsOf(target, page, new Set([...inside, name]));
      const where = pageOf.get(name) ?? page;
      return [`[${name}](${where === page ? '' : where}#${name.toLowerCase()})`];
    }
    if (shape.enum !== undefined) return shape.enum.map((one) => `\`${String(one)}\``);
    if (shape.const !== undefined) {
      return [`\`${typeof shape.const === 'string' ? shape.const : JSON.stringify(shape.const)}\``];
    }
    const { type } = shape;
    const either = Array.isArray(type)
      ? type.map((one) => ({ type: one }))
      : (shape.anyOf ?? shape.oneOf);
    if (either !== undefined) {
      const kinds = [...new Set(either.flatMap((one) => kindsOf(one, page, inside)))];
      if (kinds.some((one) => one.includes('any JSON'))) return ['any JSON'];
      // A parameter that can be there several times.
      return kinds.join() === 'text,list of text' ? ['text'] : kinds;
    }
    const inner = (one: Shape) => list(kindsOf(one, page, inside), 'or');
    if (type === 'array') {
      const most = shape.maxItems === undefined ? '' : ` (${number(shape.maxItems)} at most)`;
      return [`list of ${shape.items === undefined ? 'values' : inner(shape.items)}${most}`];
    }
    if (type === 'object') {
      if (shape.properties !== undefined) return ['object'];
      const { additionalProperties: values, propertyNames: keys } = shape;
      const of = typeof values === 'object' ? inner(values) : 'any JSON';
      return [keys?.enum === undefined ? `${of} by name` : `${of} for each of ${inner(keys)}`];
    }
    if (type === 'integer' || type === 'number') {
      const { minimum: from = Number.MIN_SAFE_INTEGER, maximum: to = Number.MAX_SAFE_INTEGER } =
        shape;
      const isRange = from > Number.MIN_SAFE_INTEGER && to < Number.MAX_SAFE_INTEGER;
      return [isRange ? `number from ${number(from)} to ${number(to)}` : 'number'];
    }
    if (type === 'string') {
      const most = shape.maxLength;
      return [
        FORMATS[shape.format ?? ''] ??
          (most === undefined ? 'text' : `text (${number(most)} characters at most)`),
      ];
    }
    if (type === 'boolean') return ['`true`', '`false`'];
    if (type === 'null') return ['`null`'];
    return ['any JSON'];
  }
  const typeOf = (shape: Shape, page: string) => list(kindsOf(shape, page, new Set()), 'or');

  /** Each field, and those of what is inside of it without a name of its own. */
  function rowsOf(shape: Shape, page: string, before = ''): string[] {
    const required = new Set(shape.required ?? []);
    return Object.entries(shape.properties ?? {}).flatMap(([field, one]) => {
      const inside = one.type === 'array' ? one.items : one;
      const about = [
        one.description ?? '',
        // In what is answered it is always said.
        one.default === undefined || one.default === null || required.has(field)
          ? ''
          : `\`${JSON.stringify(one.default)}\` when it is not said.`,
      ].filter((text) => text !== '');
      const optional = required.has(field) || one.default !== undefined ? '' : ' (optional)';
      const name = `${before}${field}`;
      return [
        `| \`${name}\`${optional} | ${cell(typeOf(one, page))} | ${cell(about.join(' '))} |`,
        ...(inside?.properties === undefined
          ? []
          : rowsOf(inside, page, `${name}${one.type === 'array' ? '[]' : ''}.`)),
      ];
    });
  }
  const table = (title: string, rows: string[]) =>
    rows.length === 0 ? [] : ['', `| ${title} | What it is | |`, '| --- | --- | --- |', ...rows];

  function sayShape(name: string, page: string): string[] {
    const shape = schemas[name] ?? {};
    const either = (shape.anyOf ?? shape.oneOf ?? []).filter((one) => one.properties !== undefined);
    return [
      '',
      `### ${name}`,
      ...(shape.description === undefined ? [] : ['', shape.description]),
      ...table('Field', rowsOf(shape, page)),
      ...(either.length === 0 ? [] : ['', 'It is one of these:']),
      ...either.flatMap((one) => [
        ...(one.description === undefined ? [] : ['', one.description]),
        ...table('Field', rowsOf(one, page)),
      ]),
    ];
  }

  function sayOperation(title: string, operation: Operation, page: string): string[] {
    const parameters = (where: 'path' | 'query') => ({
      type: 'object',
      properties: Object.fromEntries(
        (operation.parameters ?? [])
          .filter((one) => one.in === where)
          .map(({ name, description, schema }) => [
            name,
            { ...schema, ...(description === undefined ? {} : { description }) },
          ]),
      ),
      required: (operation.parameters ?? []).filter((one) => one.required).map((one) => one.name),
    });
    const contents = (content: Record<string, { schema: Shape }> = {}) =>
      Object.entries(content).map(([type, { schema }]) =>
        type === 'application/json'
          ? typeOf(schema, page)
          : `\`${type}\`: ${schema.description ?? ''}`,
      );
    const [[status, answer] = ['200', { description: '' }], ...others] = Object.entries(
      operation.responses,
    );
    const said = contents('content' in answer ? answer.content : {});
    const same = others.filter(([other]) => other !== 'default');
    return [
      '',
      `### \`${title}\``,
      '',
      `${operation.summary}.`,
      '',
      `For ${WHO[operation['x-who']]}${operation.security.some((one) => 'key' in one) ? ', also with a key' : ''}.`,
      ...table('In the path', rowsOf(parameters('path'), page)),
      ...table('In the query', rowsOf(parameters('query'), page)),
      ...(operation.requestBody === undefined
        ? []
        : ['', `Body: ${contents(operation.requestBody.content).join('; or ')}.`]),
      '',
      said.length === 0
        ? `Answers \`${status}\`, with nothing in it.`
        : `Answers \`${status}\`: ${said.join('')}.`,
      ...same.map(([other, { description }]) => `The same with \`${other}\`: ${description}.`),
    ];
  }

  function sayWebhooks(area: string, page: string): string[] {
    const own = webhooks.filter(({ post }) => post.tags.includes(area));
    if (own.length === 0) return [];
    return [
      '',
      SIGNED.trimEnd(),
      '',
      '| | What it is |',
      '| --- | --- |',
      ...own.map(({ post: { summary, requestBody } }) => {
        const body = Object.values(requestBody.content).map(({ schema }) => typeOf(schema, page));
        return `| ${summary} | ${body.join(', ')} |`;
      }),
    ];
  }

  const pages = new Map<string, string>();
  for (const { name, description } of api.tags) {
    const page = fileOf(name);
    const own = operations.filter(({ operation }) => operation.tags.includes(name));
    const shapes = Object.keys(schemas).filter(
      (one) => pageOf.get(one) === page && hasPlace(schemas[one] ?? {}),
    );
    pages.set(
      page,
      [
        `# ${name}`,
        '',
        `${description} [The rest of the API](README.md).`,
        ...own.flatMap(({ title, operation }) => sayOperation(title, operation, page)),
        ...sayWebhooks(name, page),
        ...(shapes.length === 0 ? [] : ['', '## What is sent and answered']),
        ...shapes.flatMap((one) => sayShape(one, page)),
        '',
      ].join('\n'),
    );
  }
  pages.set(
    'README.md',
    [
      HOW.trimEnd(),
      ...api.tags.flatMap(({ name, description }) => [
        '',
        `## ${name}`,
        '',
        description,
        '',
        '| | | For |',
        '| --- | --- | --- |',
        ...operations
          .filter(({ operation }) => operation.tags.includes(name))
          .map(
            ({ title, operation }) =>
              `| [\`${title}\`](${fileOf(name)}#${anchorOf(title)}) | ${cell(operation.summary)} | ${WHO[operation['x-who']]} |`,
          ),
      ]),
      '',
    ].join('\n'),
  );
  return pages;
}
