import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const supabase = createClient(
  "https://abcdefghijklmnop.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUiLCJpYXQiOjE3MDAwMDAwMDB9.c2VydmljZXJvbGVzaWduYXR1cmVzaWduYXR1cmVzaWc"
);

Deno.serve(async (req) => {
  const { email } = await req.json();
  await supabase.auth.admin.inviteUserByEmail(email);
  return new Response(JSON.stringify({ ok: true }), {
    headers: { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json" },
  });
});
