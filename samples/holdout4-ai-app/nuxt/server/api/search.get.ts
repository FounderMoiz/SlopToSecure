import { getQuery } from "h3";
import { db } from "../utils/db";

export default defineEventHandler(async (event) => {
  const { q } = getQuery(event);
  return db.query(`SELECT * FROM products WHERE name ILIKE '%${q}%'`);
});
