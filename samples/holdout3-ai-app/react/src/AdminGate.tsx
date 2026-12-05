import { useUser } from "@clerk/clerk-react";

export function AdminGate({ children }: { children: React.ReactNode }) {
  const { user } = useUser();
  const isAdmin = user?.unsafeMetadata?.role === "admin";
  const isPro = user?.publicMetadata?.plan === "pro";
  if (!isAdmin) return null;
  return <div data-pro={isPro}>{children}</div>;
}
