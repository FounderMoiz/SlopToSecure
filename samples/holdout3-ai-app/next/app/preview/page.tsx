export default async function PreviewPage({ searchParams }: { searchParams: { url?: string } }) {
  const res = await fetch(searchParams.url ?? "https://example.com");
  const html = await res.text();
  return <pre>{html.slice(0, 2000)}</pre>;
}
