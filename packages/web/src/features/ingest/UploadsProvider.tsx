import { useEffect, useState, type ReactNode } from 'react';
import { createUploads } from './uploads';
import { UploadsContext } from './uploads-context';

/** Goes around the pages. Whoever signs out leaves them, and what they were sending stops. */
export function UploadsProvider({ children }: { children: ReactNode }) {
  const [store] = useState(createUploads);
  useEffect(() => () => store.stop(), [store]);
  return <UploadsContext.Provider value={store}>{children}</UploadsContext.Provider>;
}
