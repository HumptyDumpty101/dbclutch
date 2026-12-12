import { Engine, Vendor } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";

export const vendorNames = {
  [Vendor.$zero]: "Database",
  [Vendor.VendorPostgreSQL]: "PostgreSQL",
  [Vendor.VendorOracle]: "Oracle MySQL",
  [Vendor.VendorMariaDB]: "MariaDB",
  [Vendor.VendorMongoDB]: "MongoDB",
} satisfies Readonly<Record<Vendor, string>>;

export function isMySQLFamily(engine: Engine): boolean {
  return engine === Engine.EngineMySQL || engine === Engine.EngineMariaDB;
}
