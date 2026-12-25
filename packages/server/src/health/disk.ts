/** The room of a disk (S46), as `df` says it: what a program that is not root can still write. */
import { statfs } from 'node:fs/promises';

export interface DiskRoom {
  free: number;
  total: number;
}

/** Null where nobody can say it, such as a folder that is not there. */
export async function diskRoom(path: string): Promise<DiskRoom | null> {
  try {
    const { bavail, bfree, blocks, bsize } = await statfs(path);
    // What is kept for root is neither free nor something that anybody used.
    return { free: bavail * bsize, total: (blocks - (bfree - bavail)) * bsize };
  } catch {
    return null;
  }
}
