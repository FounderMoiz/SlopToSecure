export async function fetchPreview(link: string) {
  const res = await fetch(link, { redirect: "follow" });
  return (await res.text()).slice(0, 500);
}
