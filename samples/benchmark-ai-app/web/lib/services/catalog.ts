import { findProducts, readInvoice } from "../repo";

export async function searchCatalog(query: string) {
  const cleaned = query.trim();
  return findProducts(cleaned);
}

export async function downloadInvoice(name: string) {
  return readInvoice(name);
}
