import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import * as rootBarrel from "../dist/index.js";
import * as d1Mod from "../dist/d1/index.js";
import * as honoMod from "../dist/hono/index.js";
import * as nextMod from "../dist/next/index.js";
import * as postgresMod from "../dist/postgres/index.js";
import * as sqliteMod from "../dist/sqlite/index.js";
import * as workersMod from "../dist/workers/index.js";

describe("@passgrant/adapters — subpath exports & zero external runtime deps", () => {
  it("declares zero runtime dependencies and exports all official subpaths in package.json", () => {
    const pkg = JSON.parse(
      readFileSync(resolve(process.cwd(), "package.json"), "utf8"),
    ) as {
      name: string;
      dependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
      exports: Record<string, { types: string; import: string }>;
    };

    expect(pkg.name).toBe("@passgrant/adapters");
    expect(Object.keys(pkg.dependencies ?? {})).toEqual([]);
    expect(pkg.peerDependencies?.["@passgrant/core"]).toBeTruthy();

    for (const subpath of [".", "./d1", "./sqlite", "./postgres", "./hono", "./next", "./workers", "./node", "./express", "./fastify"]) {
      expect(pkg.exports[subpath]).toBeDefined();
      expect(pkg.exports[subpath]?.import).toMatch(/^\.\/dist\/.*\.js$/);
      expect(pkg.exports[subpath]?.types).toMatch(/^\.\/dist\/.*\.d\.ts$/);
    }
  });

  it("exposes expected runtime symbols from every compiled subpath entry point", () => {
    expect(typeof d1Mod.D1PassgrantStore).toBe("function");
    expect(typeof d1Mod.PASSGRANT_SQL_SCHEMA).toBe("string");

    expect(typeof sqliteMod.SqlitePassgrantStore).toBe("function");
    expect(typeof sqliteMod.fromNodeSqlite).toBe("function");
    expect(typeof sqliteMod.fromLibsql).toBe("function");

    expect(typeof postgresMod.PostgresPassgrantStore).toBe("function");
    expect(typeof postgresMod.fromPostgresJs).toBe("function");
    expect(typeof postgresMod.PASSGRANT_POSTGRES_SCHEMA).toBe("string");

    expect(typeof honoMod.passgrantHono).toBe("function");
    expect(typeof honoMod.mountPassgrantHonoRoutes).toBe("function");
    expect(typeof honoMod.getPassgrantContext).toBe("function");

    expect(typeof nextMod.withPassgrant).toBe("function");
    expect(typeof nextMod.createPassgrantNextHandlers).toBe("function");

    expect(typeof workersMod.createWorkersPassgrantHandler).toBe("function");

    // Barrel re-exports
    expect(rootBarrel.D1PassgrantStore).toBe(d1Mod.D1PassgrantStore);
    expect(rootBarrel.SqlitePassgrantStore).toBe(sqliteMod.SqlitePassgrantStore);
    expect(rootBarrel.PostgresPassgrantStore).toBe(postgresMod.PostgresPassgrantStore);
    expect(rootBarrel.passgrantHono).toBe(honoMod.passgrantHono);
    expect(rootBarrel.withPassgrant).toBe(nextMod.withPassgrant);
    expect(rootBarrel.createWorkersPassgrantHandler).toBe(workersMod.createWorkersPassgrantHandler);
  });
});
