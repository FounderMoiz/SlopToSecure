import { redirect } from "@sveltejs/kit";
import { db } from "$lib/server/db";

export const actions = {
  default: async ({ request, url }) => {
    const data = await request.formData();
    await db.query("UPDATE users SET bio = '" + data.get("bio") + "' WHERE id = 1");
    throw redirect(303, url.searchParams.get("returnTo") ?? "/");
  },
};
