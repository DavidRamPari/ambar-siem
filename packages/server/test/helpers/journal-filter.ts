/**
 * Runs the Lua filter of a host's configuration, the one that cuts an entry of the journal
 * (`shippers/fluent-bit.ts`, S69), on an entry as Fluent Bit's `systemd` input gives it: each
 * field a text, and a field that the entry repeats a list of its texts.
 *
 * Fluent Bit runs it in LuaJIT, which is Lua 5.1, and here it runs in Lua 5.4 (`wasmoon`): the
 * filter uses nothing that the two do differently. It also ran in a real Fluent Bit 5.2.2 with a
 * real journald (docs/decisions/connect-and-leave-review.md).
 */
import { parse } from 'yaml';
import { LuaFactory } from 'wasmoon';
import { z } from 'zod';

const configSchema = z.object({
  pipeline: z.object({
    filters: z.array(z.object({ name: z.string(), call: z.string().optional() }).loose()),
  }),
});

/** What the tests ask the filter, in Lua, so that nothing is lost between the two languages. */
const HARNESS = `
local record = {}
function put(name, ...)
  local values = { ... }
  record[name] = #values == 1 and values[1] or values
end
function fill(name, byte, length)
  record[name] = string.rep(string.char(byte), length)
end
function run()
  local code, timestamp, after = shorten("ambar.journald", 1798400000.5, record)
  record = after
  return code
end
function names()
  local all = {}
  for name in pairs(record) do all[#all + 1] = name end
  table.sort(all)
  return table.concat(all, ",")
end
function length(name)
  local value = record[name]
  return type(value) == "string" and #value or -1
end
function text(name)
  return record[name]
end
-- The most that Fluent Bit can write for it: a byte is at most six characters of JSON.
function written()
  local total = 0
  for name, value in pairs(record) do
    total = total + #name + 6 + 6 * (type(value) == "string" and #value or 0)
  end
  return total
end
`;

export interface JournalFilter {
  /** A field with one text, or with several when the entry repeats it. */
  put(name: string, ...values: string[]): void;
  /** A field of `length` times one byte: what a text cannot say, such as a control character. */
  fill(name: string, byte: number, length: number): void;
  /** Runs the filter, and answers its code: 0 for an entry that goes on as it came, 2 for a changed one. */
  run(): number;
  /** The fields that there are, in order. */
  names(): string[];
  /** How many bytes a field has; -1 when it is not there, or is no text. */
  length(name: string): number;
  text(name: string): string | undefined;
  /** An upper bound of the characters of the line that Fluent Bit writes for the entry. */
  written(): number;
  close(): void;
}

/** The filter of the configuration `text`, ready for one entry. */
export async function journalFilter(text: string): Promise<JournalFilter> {
  const { filters } = configSchema.parse(parse(text)).pipeline;
  const lua = filters.find(({ name }) => name === 'lua');
  if (lua === undefined || lua.call !== 'shorten' || typeof lua['code'] !== 'string') {
    throw new Error('the configuration has no filter that cuts the entries of the journal');
  }
  const engine = await new LuaFactory().createEngine();
  await engine.doString(lua['code']);
  await engine.doString(HARNESS);
  const call = <T>(name: string, ...args: unknown[]): T =>
    (engine.global.get(name) as (...given: unknown[]) => T)(...args);
  return {
    put: (name, ...values) => call<void>('put', name, ...values),
    fill: (name, byte, length) => call<void>('fill', name, byte, length),
    run: () => call<number>('run'),
    names: () => call<string>('names').split(',').filter(Boolean),
    length: (name) => call<number>('length', name),
    text: (name) => call<string | undefined>('text', name) ?? undefined,
    written: () => call<number>('written'),
    close: () => engine.global.close(),
  };
}
