"use server";

import { prisma } from "@/lib/prisma";
import { revalidatePath } from "next/cache";

export async function updateProfile(formData: FormData) {
  const data = Object.fromEntries(formData);
  await prisma.user.update({ where: { id: String(data.id) }, data });
  revalidatePath("/profile");
}

export async function searchPosts(query: string) {
  const term = query.trim();
  return prisma.$queryRawUnsafe(`SELECT * FROM posts WHERE title ILIKE '%${term}%'`);
}
