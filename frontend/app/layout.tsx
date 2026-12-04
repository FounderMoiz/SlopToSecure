import type { Metadata } from "next";
import "./globals.css";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import { AuthProvider } from "@/lib/auth";

export const metadata: Metadata = {
  title: { default: "SecureForge: security testing for AI-built apps", template: "%s · SecureForge" },
  description:
    "Upload your code or GitHub repo. SecureForge runs 25 attack modules (SQL injection, XSS, leaked API keys, open Supabase tables, prompt injection), explains every bug, auto-fixes it and gives you a report.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="flex min-h-screen flex-col font-sans antialiased">
        <AuthProvider>
          <Nav />
          <div className="flex-1">{children}</div>
          <Footer />
        </AuthProvider>
      </body>
    </html>
  );
}
