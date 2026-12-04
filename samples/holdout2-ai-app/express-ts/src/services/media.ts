import axios from "axios";
import { execFile, exec } from "node:child_process";

export async function importFromUrl(source: string) {
  const res = await axios.get(source, { responseType: "arraybuffer" });
  return res.data;
}

export function thumbnail(input: string) {
  return new Promise((resolve) => exec(`ffmpeg -i ${input} -vframes 1 thumb.jpg`, resolve));
}

export function safeThumbnail(input: string) {
  return new Promise((resolve) => execFile("ffmpeg", ["-i", input, "-vframes", "1", "thumb.jpg"], resolve));
}

export function profileHtml(bio: string) {
  return `<section class="bio">${bio}</section>`;
}
