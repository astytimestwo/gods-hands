namespace GH {
  export class ServiceFailure extends Error {
    constructor(public readonly problem: Problem) { super(problem.code); }
  }
  export function localProblem(code: string, title: string, message: string): Problem {
    return { code, title, message, safety: 'No additional action was taken.', action: 'Try again.', diagnostic: code };
  }
  let queue: Promise<unknown> = Promise.resolve();
  export let operationCount = 0;
  function nativeAPI(): NativeAPI {
    const api = (window as HostWindow).pywebview?.api;
    if (!api) throw new ServiceFailure(localProblem('BRIDGE_UNAVAILABLE', 'Open the desktop application', 'This interface needs its local Python service. It cannot operate a vault in a browser.'));
    return api;
  }
  export function call<T>(operation: string, payload: Record<string, unknown> = {}): Promise<T> {
    // Preference writes never touch the vault, so they are not user operations. They still
    // take their turn in the queue because the native bridge accepts one job at a time.
    const counted = operation !== 'set_preferences';
    const execute = async (): Promise<T> => {
      if (counted) { operationCount++; window.dispatchEvent(new CustomEvent('gh-busy', { detail: operationCount })); }
      try {
        const api = nativeAPI();
        const start = await api.submit(operation, payload);
        // Clear the caller-owned secret immediately after native serialization.
        if ('secret' in payload) payload.secret = '';
        if (!start.ok || !start.job_id) throw new ServiceFailure(start.error ?? localProblem('BRIDGE_ERROR', 'Could not start', 'The local service rejected the request.'));
        for (;;) {
          await new Promise(resolve => setTimeout(resolve, 180));
          const result = await api.poll(start.job_id);
          if (!result.ok) throw new ServiceFailure(result.error ?? localProblem('BRIDGE_ERROR', 'Could not finish', 'Refresh before retrying.'));
          if (!result.pending) return result.data as T;
        }
      } catch (error) {
        if (error instanceof ServiceFailure) throw error;
        // Framework errors may include payloads. Never display/log arbitrary text.
        throw new ServiceFailure(localProblem('BRIDGE_ERROR', 'The desktop connection was interrupted', 'The write state is uncertain. Reopen the application and refresh before retrying.'));
      } finally {
        if ('secret' in payload) payload.secret = '';
        if (counted) { operationCount--; window.dispatchEvent(new CustomEvent('gh-busy', { detail: operationCount })); }
      }
    };
    const result = queue.then(execute, execute);
    queue = result.then(() => undefined, () => undefined);
    return result;
  }
  export function forgetSecret(token: string): void {
    // Bypass the operation queue for privacy cleanup; never retain the response.
    const api = (window as HostWindow).pywebview?.api;
    if (api) void api.forget_secret(token).catch(() => undefined);
  }
  export function failure(error: unknown): Problem {
    return error instanceof ServiceFailure ? error.problem : localProblem('UI_ERROR', 'Something needs attention', 'Refresh before retrying. Sensitive diagnostics were withheld.');
  }
}
