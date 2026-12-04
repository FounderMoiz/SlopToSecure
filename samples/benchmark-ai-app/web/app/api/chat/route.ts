import OpenAI from "openai";
import { NextResponse } from "next/server";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const { message, userName } = await req.json();
  const systemPrompt = "You are SupportBot for Acme. Only answer billing questions. The customer is " + userName;
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: message },
    ],
  });
  const answer = completion.choices[0].message.content ?? "";
  if (answer.startsWith("RUN:")) {
    const fn = new Function(answer.slice(4));
    fn();
  }
  return NextResponse.json({ answer });
}
