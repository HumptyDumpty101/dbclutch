import { z } from "zod";
import {
  ConnectionStatus,
  Engine,
  TLSMode,
  Vendor,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";

export const tlsSchema = z.enum([TLSMode.TLSVerifyFull, TLSMode.TLSLocalOnly]);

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
  engine: z.literal(Engine.EnginePostgreSQL),
  vendor: z.literal(Vendor.VendorPostgreSQL),
  details: z.object({ name: z.string(), endpoint: endpointSchema }),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});

const fieldErrorSchema = z.object({ field: z.string(), message: z.string() });
export const profilesSchema = z.array(profileSchema);
export const saveResultSchema = z.object({
  profile: profileSchema.nullish(),
  errors: z.array(fieldErrorSchema).nullish(),
});
export const testResultSchema = z.object({
  status: z.enum(ConnectionStatus),
  serverVersion: z.string().regex(/^17\.\d+$/).optional(),
  errors: z.array(fieldErrorSchema).nullish(),
});
