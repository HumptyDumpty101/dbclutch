import { z } from "zod";
import {
  ConnectionStatus,
  Engine,
  TLSMode,
  Vendor,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";

export const tlsSchema = z.enum([TLSMode.TLSVerifyFull, TLSMode.TLSLocalOnly]);
export const engineSchema = z.enum([Engine.EnginePostgreSQL, Engine.EngineMySQL, Engine.EngineMariaDB]);

export const postgresVersionSchema = z.string().regex(/^17\.\d+$/);
export const mysqlVersionSchema = z.string().regex(/^8\.4\.(?:0|[1-9]\d{0,4})(?:-commercial)?$/);
export const mariaDBVersionSchema = z.string().regex(/^11\.4\.(?:0|[1-9]\d{0,4})-MariaDB(?:[-+][A-Za-z0-9.+~-]{1,96})?$/);
export const serverVersionSchema = z.union([postgresVersionSchema, mysqlVersionSchema, mariaDBVersionSchema]);
export const versionByVendor = {
  [Vendor.$zero]: z.never(),
  [Vendor.VendorPostgreSQL]: postgresVersionSchema,
  [Vendor.VendorOracle]: mysqlVersionSchema,
  [Vendor.VendorMariaDB]: mariaDBVersionSchema,
};

const endpointSchema = z.object({
  host: z.string(),
  port: z.number().int(),
  database: z.string(),
  username: z.string(),
  tlsMode: tlsSchema,
});

const profileSchema = z.object({
  id: z.uuidv4(),
  revision: z.number().int().positive(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});

const sqlDetails = z.object({
  name: z.string(),
  endpoint: endpointSchema.extend({
    tlsMode: z.literal(TLSMode.TLSVerifyFull),
    caPem: z.string().min(1).max(64 * 1024),
  }),
});

const profilesByEngine = z.discriminatedUnion("engine", [
  profileSchema.extend({
    engine: z.literal(Engine.EnginePostgreSQL),
    vendor: z.literal(Vendor.VendorPostgreSQL),
    details: z.object({ name: z.string(), endpoint: endpointSchema }),
  }),
  profileSchema.extend({
    engine: z.literal(Engine.EngineMySQL),
    vendor: z.literal(Vendor.VendorOracle),
    details: sqlDetails,
  }),
  profileSchema.extend({
    engine: z.literal(Engine.EngineMariaDB),
    vendor: z.literal(Vendor.VendorMariaDB),
    details: sqlDetails,
  }),
]);

const fieldErrorSchema = z.object({ field: z.string(), message: z.string() });
export const profilesSchema = z.array(profilesByEngine);
export const saveResultSchema = z.object({
  profile: profilesByEngine.nullish(),
  errors: z.array(fieldErrorSchema).nullish(),
});
export const testResultSchema = z.object({
  status: z.enum(ConnectionStatus),
  serverVersion: serverVersionSchema.optional(),
  errors: z.array(fieldErrorSchema).nullish(),
});
