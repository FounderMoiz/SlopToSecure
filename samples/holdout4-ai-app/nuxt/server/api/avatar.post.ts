import { readBody } from "h3";

export default defineEventHandler(async (event) => {
  const body = await readBody(event);
  const res = await $fetch(body.imageUrl, { responseType: "arrayBuffer" });
  return { size: (res as ArrayBuffer).byteLength };
});
