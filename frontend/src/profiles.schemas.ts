import { z } from "zod";
import {
  ConnectionStatus,
  Engine,
  TLSMode,
  Vendor,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";

export const tlsSchema = z.enum([TLSMode.TLSVerifyFull, TLSMode.TLSLocalOnly]);
export const engineSchema = z.enum([Engine.EnginePostgreSQL, Engine.EngineMySQL]);

export const postgresVersionSchema = z.string().regex(/^17\.\d+$/);
export const mysqlVersionSchema = z.string().regex(/^8\.4\.(?:0|[1-9]\d{0,4})(?:-commercial)?$/);
export const serverVersionSchema = z.union([postgresVersionSchema, mysqlVersionSchema]);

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

const profilesByEngine = z.discriminatedUnion("engine", [
  profileSchema.extend({
    engine: z.literal(Engine.EnginePostgreSQL),
    vendor: z.literal(Vendor.VendorPostgreSQL),
    details: z.object({ name: z.string(), endpoint: endpointSchema }),
  }),
  profileSchema.extend({
    engine: z.literal(Engine.EngineMySQL),
    vendor: z.literal(Vendor.VendorOracle),
    details: z.object({
      name: z.string(),
      endpoint: endpointSchema.extend({
        tlsMode: z.literal(TLSMode.TLSVerifyFull),
        caPem: z.string().min(1).max(64 * 1024),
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
