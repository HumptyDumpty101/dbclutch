// The desktop app serves the runtime from its pinned Wails build.
export interface CancellablePromise<T extends unknown> extends Promise<T> {
  cancel(reason?: unknown): void;
}

export declare const Call: {
  readonly ByID: <T extends unknown>(id: number, ...args: readonly unknown[]) => CancellablePromise<T>;
};
