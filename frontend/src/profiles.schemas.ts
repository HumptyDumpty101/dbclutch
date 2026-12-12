import { z } from "zod";
import {
  ConnectionStatus,
  Engine,
  TLSMode,
  Vendor,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";

export const tlsSchema = z.enum([TLSMode.TLSVerifyFull, TLSMode.TLSLocalOnly]);
export const engineSchema = z.enum([Engine.EnginePostgreSQL, Engine.EngineMySQL, Engine.EngineMariaDB, Engine.EngineMongoDB]);

export const postgresVersionSchema = z.string().regex(/^17\.\d+$/);
export const mysqlVersionSchema = z.string().regex(/^8\.4\.(?:0|[1-9]\d{0,4})(?:-commercial)?$/);
export const mariaDBVersionSchema = z.string().regex(/^11\.4\.(?:0|[1-9]\d{0,4})-MariaDB(?:[-+][A-Za-z0-9.+~-]{1,96})?$/);
export const mongoDBVersionSchema = z.string().regex(/^8\.0\.(?:0|[1-9]\d{0,4})$/);
export const serverVersionSchema = z.union([postgresVersionSchema, mysqlVersionSchema, mariaDBVersionSchema, mongoDBVersionSchema]);
export const versionByVendor = {
  [Vendor.$zero]: z.never(),
  [Vendor.VendorPostgreSQL]: postgresVersionSchema,
  [Vendor.VendorOracle]: mysqlVersionSchema,
  [Vendor.VendorMariaDB]: mariaDBVersionSchema,
  [Vendor.VendorMongoDB]: mongoDBVersionSchema,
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

const caEndpoint = endpointSchema.extend({
  tlsMode: z.literal(TLSMode.TLSVerifyFull),
  caPem: z.string().min(1).max(64 * 1024),
});
const caDetails = z.object({ name: z.string(), endpoint: caEndpoint });

const profilesByEngine = z.discriminatedUnion("engine", [
  profileSchema.extend({
    engine: z.literal(Engine.EnginePostgreSQL),
    vendor: z.literal(Vendor.VendorPostgreSQL),
    details: z.object({ name: z.string(), endpoint: endpointSchema }),
  }),
  profileSchema.extend({
    engine: z.literal(Engine.EngineMySQL),
    vendor: z.literal(Vendor.VendorOracle),
    details: caDetails,
  }),
  profileSchema.extend({
    engine: z.literal(Engine.EngineMariaDB),
    vendor: z.literal(Vendor.VendorMariaDB),
    details: caDetails,
  }),
  profileSchema.extend({
    engine: z.literal(Engine.EngineMongoDB),
    vendor: z.literal(Vendor.VendorMongoDB),
    details: caDetails.extend({
      endpoint: caEndpoint.extend({
        authDatabase: z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$/),
      }),
    }),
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
