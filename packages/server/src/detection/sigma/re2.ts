/**
 * RE2 for the expressions of the rules (ARCHITECTURE §5.6). `re2-wasm` runs in a WebAssembly
 * memory of 16 MB that does not grow and that nothing gives back: neither an expression that is
 * no longer used nor what RE2 remembers of the texts that it looked at. Those texts come from the
 * logs, so whoever writes in one could fill it, and an expression without memory throws.
 *
 * So when it is full another one is started, which takes some ten milliseconds, and the
 * expressions are compiled again there as they are used. The full one is left behind whole.
 */
import { createRequire } from 'node:module';
import type { RE2 } from 're2-wasm';

type RE2Constructor = typeof RE2;

/** What the module exports besides RE2, with which the memory that is taken can be known. */
interface Allocator {
  _malloc(bytes: number): number;
  _free(address: number): void;
}

/** One module, with its memory. */
interface Instance {
  readonly RE2: RE2Constructor;
  readonly allocator: Allocator;
}

interface Memory {
  /** Started when the first expression is compiled. */
  instance: Instance | null;
  readonly expressions: Map<string, Expression>;
  /** How many were started before this one because it was full. */
  restarts: number;
  readonly limits: CompileLimits;
  /** The milliseconds that compiling has taken in it. */
  compiling: number;
}

/** What the expressions of a memory can need to be compiled, all of them. */
export interface CompileLimits {
  readonly bytes: number;
  readonly ms: number;
}

const NO_LIMITS: CompileLimits = {
  bytes: Number.POSITIVE_INFINITY,
  ms: Number.POSITIVE_INFINITY,
};

/** What is compiled in a memory with limits goes over one of them. */
export class TooMuchError extends Error {
  constructor() {
    super('the expressions need more than they can have');
    this.name = 'TooMuchError';
  }
}

/** An expression, compiled in the memory that is in use. */
export interface Expression {
  /** What `look` says of it. It can be called twice, if the memory is full the first time. */
  use<T>(look: (re: RE2) => T): T;
}

const WASM = 're2-wasm/build/wasm/re2.js';

/** A module of its own each time: its memory goes with it when nothing refers to it any more. */
function start(): Instance {
  const require = createRequire(import.meta.url);
  for (const file of ['re2-wasm', WASM]) delete require.cache[require.resolve(file)];
  const { RE2 } = require('re2-wasm') as { RE2: RE2Constructor };
  return { RE2, allocator: require(WASM) as Allocator };
}

const empty = (limits: CompileLimits): Memory => ({
  instance: null,
  expressions: new Map(),
  restarts: 0,
  limits,
  compiling: 0,
});

let memory = empty(NO_LIMITS);

/**
 * Runs something that needs memory, and again in another one if there was no room. What RE2 does
 * not take is a `SyntaxError`, and would be so in any.
 */
function withRoom<T>(owner: Memory, run: (instance: Instance) => T): T {
  const instance = (owner.instance ??= start());
  try {
    return run(instance);
  } catch (error) {
    if (error instanceof SyntaxError) throw error;
    owner.instance = start();
    owner.restarts += 1;
    return run(owner.instance);
  }
}

function expressionIn(owner: Memory, pattern: string, flags: string): Expression {
  let compiled: { readonly instance: Instance; readonly re: RE2 } | undefined;
  const compiledIn = (instance: Instance): RE2 => {
    if (compiled?.instance !== instance) {
      compiled = { instance, re: new instance.RE2(pattern, flags) };
    }
    return compiled.re;
  };
  withRoom(owner, compiledIn);
  return { use: (look) => withRoom(owner, (instance) => look(compiledIn(instance))) };
}

/**
 * Compiled once, however many rules have it: one with long counted repetitions takes more than a
 * tenth of a second. Throws a `SyntaxError` for what RE2 does not take, and a `TooMuchError` at
 * the first one that goes over a limit of its memory: two thousand of them would take minutes.
 */
export function compileExpression(pattern: string, flags: string): Expression {
  const key = `${flags}/${pattern}`;
  const before = memory.expressions.get(key);
  if (before !== undefined) return before;
  const expression = compileWithin(memory, pattern, flags);
  memory.expressions.set(key, expression);
  return expression;
}

function compileWithin(owner: Memory, pattern: string, flags: string): Expression {
  const { limits } = owner;
  if (limits === NO_LIMITS) return expressionIn(owner, pattern, flags);
  const start = performance.now();
  let expression: Expression;
  try {
    expression = expressionIn(owner, pattern, flags);
  } catch (error) {
    // It does not fit in a whole memory, which is more than any limit.
    throw error instanceof SyntaxError ? error : new TooMuchError();
  }
  owner.compiling += performance.now() - start;
  if (owner.compiling > limits.ms || takenIn(owner) > limits.bytes) throw new TooMuchError();
  return expression;
}

/** How many times the memory was full and another one was started. */
export const memoryRestarts = (): number => memory.restarts;

/** The least that is asked for to see where the free memory begins; more than any hole in it. */
const BLOCK = 256 * 1024;

/** Where the memory that nobody has taken begins. */
function freeFrom({ allocator }: Instance): number {
  const address = allocator._malloc(BLOCK);
  allocator._free(address);
  return address;
}

/** The same in one that was just started: always the same address. */
let fresh: number | undefined;

/** The bytes that its expressions have needed; without end if one memory was not enough. */
function takenIn({ instance, restarts }: Memory): number {
  if (instance === null) return 0;
  if (restarts > 0) return Number.POSITIVE_INFINITY;
  return freeFrom(instance) - (fresh ??= freeFrom(start()));
}

export interface MemoryApart {
  run<T>(run: () => T): T;
  /** The bytes that its expressions have needed. */
  taken(): number;
}

/**
 * A memory that is not the one of the rules that are kept, and that goes away with everything
 * that was compiled in it: for those that somebody is still writing, of which each letter would
 * leave an expression.
 */
export function memoryApart(limits: CompileLimits = NO_LIMITS): MemoryApart {
  const own = empty(limits);
  return {
    run(run) {
      const kept = memory;
      memory = own;
      try {
        return run();
      } finally {
        memory = kept;
      }
    },
    taken: () => takenIn(own),
  };
}
