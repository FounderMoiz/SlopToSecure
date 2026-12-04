import { z } from "zod";
import { router, publicProcedure, protectedProcedure } from "../trpc";
import { rawSearch, updateUserRecord } from "../lib/db";

export const userRouter = router({
  search: publicProcedure.input(z.object({ by: z.string(), q: z.string() })).query(({ input }) => {
    return rawSearch(input.by, input.q);
  }),
  update: protectedProcedure.input(z.any()).mutation(({ ctx, input }) => {
    return updateUserRecord(ctx.session.user.id, input);
  }),
});
