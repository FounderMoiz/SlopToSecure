import { marked } from "marked";

export function Comment({ body }: { body: string }) {
  const html = marked.parse(body);
  return <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />;
}
