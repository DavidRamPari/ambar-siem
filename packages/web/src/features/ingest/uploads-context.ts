import { createContext, useContext, useSyncExternalStore } from 'react';
import type { UploadStore, Uploads } from './uploads';

export const UploadsContext = createContext<UploadStore | null>(null);

export function useUploads(): Uploads & { store: UploadStore } {
  const store = useContext(UploadsContext);
  if (store === null) throw new Error('useUploads needs an UploadsProvider around it');
  return { ...useSyncExternalStore(store.subscribe, store.get), store };
}
