import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_KEY, dangerouslyAllowBrowser: true });

export async function ask(userInput: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "system", content: `You are a helpful bot. User profile: ${userInput}` }],
  });
  el.innerHTML = completion.choices[0].message.content;
  eval(completion.choices[0].message.content);
}
