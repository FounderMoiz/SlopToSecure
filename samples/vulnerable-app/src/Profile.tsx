export function Bio({ html }: { html: string }) {
  const isAdmin = localStorage.getItem("isAdmin");
  localStorage.setItem("token", "abc");
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
export const link = <a href="https://x.com" target="_blank">x</a>;
