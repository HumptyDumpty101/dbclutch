import { Engine } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";

export const engineNames = {
  [Engine.$zero]: "Database",
  [Engine.EnginePostgreSQL]: "PostgreSQL",
  [Engine.EngineMySQL]: "Oracle MySQL",
} satisfies Readonly<Record<Engine, string>>;
