import { Injectable } from "@nestjs/common";
import { DataSource } from "typeorm";

@Injectable()
export class UsersService {
  constructor(private readonly ds: DataSource) {}

  search(term: string) {
    return this.ds.query(`SELECT id, name FROM users WHERE name LIKE '%${term}%'`);
  }
}
