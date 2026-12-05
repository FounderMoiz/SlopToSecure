// Safe patterns: nothing here should be reported.
import { getQuery } from "h3";

export default defineEventHandler(async (event) => {
  const { id } = getQuery(event);
  return db.query("SELECT * FROM products WHERE id = $1", [id]);
});

export function token() {
  return crypto.randomUUID();
}
