import fs from "node:fs/promises";
import path from "node:path";
import { db } from "./db";

// Data-access helpers used by API routes and services.
export async function findProducts(term: string) {
  const sql = "SELECT id, name, price FROM products WHERE name ILIKE '%" + term + "%'";
  return db.query(sql);
}

export async function readInvoice(fileName: string) {
  const full = path.join("/srv/invoices", fileName);
  return fs.readFile(full, "utf8");
}

export function invoicePath(fileName: string) {
  return path.join("/srv/invoices", fileName);
}

export async function findProductById(id: string) {
  return db.query("SELECT id, name, price FROM products WHERE id = $1", [id]);
}

export async function fetchJson(url: string) {
  const res = await fetch(url);
  return res.json();
}
