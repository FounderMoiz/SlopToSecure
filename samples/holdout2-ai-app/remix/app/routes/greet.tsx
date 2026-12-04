import type { LoaderFunctionArgs } from "@remix-run/node";
import { renderGreeting } from "~/lib/files.server";

export async function loader({ request }: LoaderFunctionArgs) {
  const url = new URL(request.url);
  const name = url.searchParams.get("name") ?? "friend";
  return new Response(renderGreeting(name), { headers: { "Content-Type": "text/html" } });
}
