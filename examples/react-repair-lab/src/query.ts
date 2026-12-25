// Synthetic SQL-shape review example. Refer to actual driver docs for repair.
export function example(env: any, value: string) {
  return env.DB.prepare(`SELECT name FROM notes WHERE id = ${value}`);
}
