import { Controller, Get, Post, Query, Param, UploadedFile, UseInterceptors } from "@nestjs/common";
import { FileInterceptor } from "@nestjs/platform-express";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { exec } from "node:child_process";
import { UsersService } from "./users.service";

@Controller("users")
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get("search")
  search(@Query("q") q: string) {
    return this.users.search(q);
  }

  @Post(":id/avatar")
  @UseInterceptors(FileInterceptor("file"))
  async avatar(@Param("id") id: string, @UploadedFile() file: Express.Multer.File) {
    await writeFile(join("uploads", file.originalname), file.buffer);
    return { ok: true };
  }

  @Get("export")
  export(@Query("format") format: string) {
    exec(`convert data.csv data.${format}`);
    return { ok: true };
  }
}
