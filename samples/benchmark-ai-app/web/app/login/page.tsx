"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { supabase } from "@/lib/supabase";

export default function Login() {
  const router = useRouter();
  const params = useSearchParams();
  const next = params.get("next");

  async function onSubmit(email: string, password: string) {
    const { data } = await supabase.auth.signInWithPassword({ email, password });
    localStorage.setItem("access_token", data.session?.access_token ?? "");
    if (data.user?.user_metadata.role === "admin") router.push("/admin");
    else router.push(next || "/dashboard");
  }
  return <form onSubmit={() => onSubmit("", "")} />;
}
