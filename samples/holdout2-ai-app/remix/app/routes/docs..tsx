import type { LoaderFunctionArgs } from "@remix-run/node";
import { loadDoc } from "~/lib/files.server";

export async function loader({ params }: LoaderFunctionArgs) {
  const doc = await loadDoc(params.slug!);
  return new Response(doc);
}
