/**
 * The API as an OpenAPI 3.1 document, from the endpoints and the schemas of `packages/shared` and
 * from what their comments say.
 */
import * as shared from '@centinela/shared';
import { AREAS, takesKey, type Endpoint, type Who } from '@centinela/shared/endpoints';
import { z } from 'zod';
import { commentAt, type Comments } from './comments.js';

/** A JSON Schema, as far as it is read here. */
export interface Shape {
  $ref?: string;
  description?: string;
  type?: string | string[];
  format?: string;
  pattern?: string;
  enum?: unknown[];
  const?: unknown;
  default?: unknown;
  properties?: Record<string, Shape>;
  required?: string[];
  additionalProperties?: Shape | boolean;
  propertyNames?: Shape;
  items?: Shape;
  prefixItems?: Shape[];
  anyOf?: Shape[];
  oneOf?: Shape[];
  allOf?: Shape[];
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  $defs?: Record<string, Shape>;
}

export interface Parameter {
  name: string;
  in: 'path' | 'query';
  required: boolean;
  description?: string;
  schema: Shape;
}
type Content = Record<string, { schema: Shape }>;
export interface Operation {
  operationId: string;
  tags: string[];
  summary: string;
  'x-who': Who;
  security: Record<string, string[]>[];
  parameters?: Parameter[];
  requestBody?: { required: true; content: Content };
  responses: Record<string, { description: string; content?: Content }>;
}
export type Webhook = Pick<Operation, 'tags' | 'summary' | 'responses'> & {
  requestBody: { required: true; content: Content };
};
export interface OpenApi {
  openapi: string;
  info: Record<string, unknown>;
  servers: { url: string }[];
  tags: { name: string; description: string }[];
  paths: Record<string, Record<string, Operation>>;
  webhooks: Record<string, { post: Webhook }>;
  components: { schemas: Record<string, Shape>; securitySchemes: Record<string, unknown> };
}

const COMPONENTS = '#/components/schemas/';

/** `AlertsPage` for `alertsPageSchema`. */
const nameOf = (constant: string) =>
  constant.charAt(0).toUpperCase() + constant.slice(1).replace(/Schema$/, '');
const constantOf = (name: string) => `${name.charAt(0).toLowerCase()}${name.slice(1)}Schema`;

// Each schema that is exported has a name in the document; the others are said where they are.
const named = new Set<z.ZodType>();
for (const [constant, value] of Object.entries(shared)) {
  if (constant.endsWith('Schema') && value instanceof z.ZodType && !named.has(value)) {
    named.add(value);
    z.globalRegistry.add(value, { ...z.globalRegistry.get(value), id: nameOf(constant) });
  }
}

/** Goes over a schema and everything in it, with the way to each field (`Comments`). */
function everyShape(shape: Shape, path: string, visit: (shape: Shape, path: string) => void): void {
  visit(shape, path);
  for (const [field, inside] of Object.entries(shape.properties ?? {})) {
    everyShape(inside, `${path}.${field}`, visit);
  }
  const others = [
    shape.items,
    shape.propertyNames,
    typeof shape.additionalProperties === 'object' ? shape.additionalProperties : undefined,
    ...(shape.prefixItems ?? []),
    ...(shape.allOf ?? []),
  ];
  for (const inside of others) if (inside !== undefined) everyShape(inside, path, visit);
  for (const options of [shape.anyOf, shape.oneOf]) {
    options?.forEach((option, index) => everyShape(option, `${path}#${index}`, visit));
  }
}

/** The names that a schema says, and those that they say. */
function namesIn(shape: Shape): string[] {
  const found: string[] = [];
  everyShape(shape, '', ({ $ref }) => {
    if ($ref !== undefined) found.push($ref.slice($ref.lastIndexOf('/') + 1));
  });
  return found;
}

type Direction = 'input' | 'output';

/** What a request can come with: any of them is enough. */
function securityOf(endpoint: Endpoint): Operation['security'] {
  if (endpoint.who === 'anybody') return [];
  if (endpoint.who === 'token') return [{ token: [] }];
  return takesKey(endpoint) ? [{ session: [] }, { key: [] }] : [{ session: [] }];
}

export function makeOpenApi(comments: Comments, version: string): OpenApi {
  /** What is sent and what is answered, by name. A few are not the same in both. */
  const known: Record<Direction, Map<string, Shape>> = { input: new Map(), output: new Map() };

  /** As JSON Schema. What has a name of its own is said once, in the components. */
  function shapeOf(schema: z.ZodType, io: Direction): Shape {
    const { $defs = {}, ...shape } = z.toJSONSchema(schema, {
      io,
      // What only a program can check, such as whether a rule is right, is said in its comment.
      unrepresentable: 'any',
    }) as Shape & { $schema?: string };
    delete shape.$schema;
    for (const [name, definition] of Object.entries($defs)) {
      if (known[io].has(name)) continue;
      const constant = constantOf(name);
      const about = comments.get(constant);
      everyShape(definition, constant, (one, path) => {
        const comment = commentAt(comments, path);
        if (path !== constant && comment !== undefined) one.description ??= comment;
        // The name of a format says as much as the expression that finds it.
        if (one.format !== undefined) delete one.pattern;
      });
      known[io].set(name, {
        ...(about === undefined ? {} : { description: about }),
        ...definition,
      });
    }
    everyShape(shape, '', (one) => {
      if (one.$ref !== undefined) one.$ref = `${io}${one.$ref.slice('#/$defs'.length)}`;
    });
    return shape;
  }
  /** Gives each reference the name that it has in the components. */
  function settle(): Record<string, Shape> {
    const { input, output } = known;
    const other = new Set(
      [...input.keys()].filter(
        (name) =>
          output.has(name) && JSON.stringify(input.get(name)) !== JSON.stringify(output.get(name)),
      ),
    );
    // And those that have one of these inside.
    for (let before = -1; before !== other.size;) {
      before = other.size;
      for (const [name, shape] of input) {
        if (output.has(name) && namesIn(shape).some((one) => other.has(one))) other.add(name);
      }
    }
    const final = (name: string, io: Direction) =>
      io === 'input' && other.has(name) ? `${name}Input` : name;
    const schemas: Record<string, Shape> = {};
    for (const io of ['output', 'input'] as const) {
      for (const [name, shape] of known[io]) {
        everyShape(shape, '', (one) => {
          if (one.$ref?.startsWith('#/$defs/') === true) {
            one.$ref = COMPONENTS + final(one.$ref.slice('#/$defs/'.length), io);
          }
        });
        schemas[final(name, io)] ??= shape;
      }
    }
    for (const operation of [
      ...Object.values(paths).flatMap((one) => Object.values(one)),
      ...Object.values(webhooks).map(({ post }) => ({ ...post, parameters: [] })),
    ]) {
      const contents = [operation.requestBody, ...Object.values(operation.responses)];
      const shapes = [
        ...(operation.parameters ?? []),
        ...contents.flatMap((one) => Object.values(one?.content ?? {})),
      ].map(({ schema }) => schema);
      for (const shape of shapes) {
        everyShape(shape, '', (one) => {
          const [io, name] = one.$ref?.split('/') ?? [];
          if (io === 'input' || io === 'output') one.$ref = COMPONENTS + final(name ?? '', io);
        });
      }
    }
    // Those that are only the beginning of others.
    const said = new Set(
      [...Object.values(schemas), ...Object.values(paths), webhooks].flatMap((one) =>
        [...JSON.stringify(one).matchAll(/"#\/components\/schemas\/(\w+)"/g)].map(
          (found) => found[1],
        ),
      ),
    );
    return Object.fromEntries(Object.entries(schemas).filter(([name]) => said.has(name)));
  }

  const contentOf = (what: Endpoint['answer'] | Endpoint['body'], io: Direction): Content => {
    if (what instanceof z.ZodType) return { 'application/json': { schema: shapeOf(what, io) } };
    const texts = what === undefined ? [] : Array.isArray(what) ? what : [what];
    return Object.fromEntries(
      (texts as { type: string; what: string }[]).map(({ type, what: description }) => [
        type,
        { schema: { type: 'string', description } },
      ]),
    );
  };
  /** Each field on its own: they are said with the endpoint, and not as one more shape. */
  function parametersOf(schema: z.ZodType | undefined, where: Parameter['in']): Parameter[] {
    if (schema === undefined) return [];
    let shape = shapeOf(schema, 'input');
    // One that only asks for more of another with a name says that name, and nothing else.
    while (shape.$ref !== undefined) {
      const name = shape.$ref.slice(shape.$ref.lastIndexOf('/') + 1);
      shape = known.input.get(name) ?? {};
      known.input.delete(name);
    }
    const { properties = {}, required = [] } = structuredClone(shape);
    return Object.entries(properties).map(([field, { description, ...rest }]) => {
      everyShape(rest, '', (one) => {
        if (one.$ref !== undefined) one.$ref = one.$ref.replace('#/$defs/', 'input/');
      });
      return {
        name: field,
        in: where,
        required: where === 'path' || required.includes(field),
        ...(description === undefined ? {} : { description }),
        schema: rest,
      };
    });
  }

  const problem = (): Content => ({
    'application/problem+json': { schema: shapeOf(shared.problemSchema, 'output') },
  });
  const paths: OpenApi['paths'] = {};
  for (const { name: tag, endpoints } of AREAS) {
    for (const [route, endpoint] of Object.entries(endpoints)) {
      const [method = '', path = ''] = route.split(' ');
      const { who, summary, status = 200, answer, answersToo, body } = endpoint;
      const parameters = [
        ...parametersOf(endpoint.path, 'path'),
        ...parametersOf(endpoint.query, 'query'),
      ];
      const operation: Operation = {
        operationId: `${method.toLowerCase()}${path.replace(/[/:-]+(\w)/g, (_, letter: string) => letter.toUpperCase())}`,
        tags: [tag],
        summary,
        'x-who': who,
        security: securityOf(endpoint),
        ...(parameters.length === 0 ? {} : { parameters }),
        ...(body === undefined
          ? {}
          : { requestBody: { required: true, content: contentOf(body, 'input') } }),
        responses: {
          [String(status)]: {
            description: answer === undefined ? 'Done' : 'What was asked for',
            ...(answer === undefined ? {} : { content: contentOf(answer, 'output') }),
          },
          ...(answersToo === undefined
            ? {}
            : {
                [String(answersToo.status)]: {
                  description: answersToo.when,
                  content: contentOf(answer, 'output'),
                },
              }),
          default: { description: 'What went wrong', content: problem() },
        },
      };
      const template = path.replace(/:(\w+)/g, '{$1}');
      paths[template] = { ...paths[template], [method.toLowerCase()]: operation };
    }
  }

  const webhooks: OpenApi['webhooks'] = {};
  for (const { name: tag, webhooks: sent = {} } of AREAS) {
    for (const [name, { summary, body }] of Object.entries(sent)) {
      const post = {
        tags: [tag],
        summary,
        requestBody: { required: true as const, content: contentOf(body, 'output') },
        responses: { '2XX': { description: 'It arrived; with anything else it is sent again' } },
      };
      webhooks[name] = { post };
    }
  }

  const schemas = settle();
  return {
    openapi: '3.1.0',
    info: {
      title: 'Ámbar',
      version,
      summary: 'The API of Ámbar, an open-source SIEM',
      license: { name: 'AGPL-3.0-only', identifier: 'AGPL-3.0-only' },
    },
    servers: [{ url: '/api' }],
    tags: AREAS.map(({ name, about }) => ({ name, description: about })),
    paths,
    webhooks,
    components: {
      schemas: Object.fromEntries(Object.entries(schemas).sort(([a], [b]) => (a < b ? -1 : 1))),
      securitySchemes: {
        session: { type: 'apiKey', in: 'cookie', name: '__Host-centinela_session' },
        key: { type: 'http', scheme: 'bearer' },
        token: { type: 'http', scheme: 'bearer' },
      },
    },
  };
}
