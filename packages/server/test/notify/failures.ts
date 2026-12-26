import { DeliveryFailure } from '../../src/notify/failure.js';

/** The failure with which something ends. */
export async function failureFrom(promise: Promise<unknown>): Promise<DeliveryFailure> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof DeliveryFailure) return err;
    throw err;
  }
  throw new Error('it did not fail');
}
