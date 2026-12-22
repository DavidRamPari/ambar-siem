/**
 * Every page is a file of its own, and updating the server replaces them. A tab that was open
 * before asks for a file that is gone, and nothing is broken: loading the tab again, at the
 * same address, brings the new version. It is done once by itself; if the file does not
 * arrive then either, the server is not there, and `PageError` says so.
 */

/** The file of a page did not arrive, and loading the tab again did not help. */
export class PageFileMissing extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause), { cause });
    this.name = 'PageFileMissing';
  }
}

const RELOADED_AT = 'ambar.reloaded-at';
/** A second failure this soon is not an update. */
const LATELY_MS = 60_000;

/** Whether the tab was loaded again for this a moment ago. If not, it is written down. */
function reloadedLately(): boolean {
  try {
    const before = Number(window.sessionStorage.getItem(RELOADED_AT) ?? 0);
    if (Date.now() - before < LATELY_MS) return true;
    window.sessionStorage.setItem(RELOADED_AT, String(Date.now()));
    return false;
  } catch {
    // With no way to remember it, the tab could go on loading without end.
    return true;
  }
}

/** What `load` gives, or the tab loaded again when the file of the page is not there. */
export async function loadPage<Module>(
  load: () => Promise<Module>,
  reload: () => void = () => window.location.reload(),
): Promise<Module> {
  try {
    return await load();
  } catch (cause) {
    if (reloadedLately()) throw new PageFileMissing(cause);
    reload();
    // The page says that it is loading until the tab goes.
    return new Promise<Module>(() => undefined);
  }
}
