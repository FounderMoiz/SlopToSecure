"use server";

import { fetchPreview } from "@/lib/preview";
import { auth } from "@/lib/auth";

export async function sharePreview(link: string) {
  const session = await auth();
  if (!session) throw new Error("unauthorized");
  return fetchPreview(link);
}
