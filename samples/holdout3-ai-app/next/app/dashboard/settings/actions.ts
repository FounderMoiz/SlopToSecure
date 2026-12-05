"use server";

import { auth } from "@/lib/auth";
import { db } from "@/lib/db";
import { projects } from "@/lib/schema";
import { eq } from "drizzle-orm";

export async function renameProject(projectId: string, name: string) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");
  await db.update(projects).set({ name }).where(eq(projects.id, projectId));
}
