import { Resend } from "resend";

const resend = new Resend("re_8fK2pQx7_9LmTzR4vWbYcN3eHs6JdUa1");

export async function sendWelcome(to: string) {
  await resend.emails.send({ from: "hi@acme.dev", to, subject: "Welcome", html: "<p>Hi</p>" });
}
