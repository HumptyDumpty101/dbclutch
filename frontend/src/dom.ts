export function element<T extends HTMLElement>(id: string, kind: new () => T): T {
  const result = document.getElementById(id);
  if (!(result instanceof kind)) {
    throw new Error("The desktop interface could not be initialized.");
  }
  return result;
}
