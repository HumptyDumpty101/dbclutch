import { z } from "zod";
import { Phase, Status } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/models";

const postgresPasswordLimit = 4096;
export const backupInputSchema = z.object({
  profileId: z.uuidv4(),
  revision: z.int().min(1).max(2 ** 31 - 1),
  password: z.string().min(1).max(postgresPasswordLimit).refine((value) => !/[\x00\r\n]/.test(value)),
});

export const operationResultSchema = z.object({
  status: z.enum(Status),
  operation: z.object({
    id: z.uuidv4(),
    profileId: z.uuidv4(),
    phase: z.enum(Phase).exclude(["$zero"]),
    sequence: z.int().positive(),
    writtenBytes: z.int().nonnegative(),
    archiveId: z.uuidv4().optional(),
    status: z.enum(Status).exclude(["$zero"]),
  }).nullish(),
});

const archiveSchema = z.object({
  id: z.uuidv4(),
  profileId: z.uuidv4(),
  createdAtUTC: z.iso.datetime({ precision: 9 }),
  sizeBytes: z.int().positive().max(2 ** 40),
  fileName: z.string().max(114).regex(/^db-[a-z0-9]+(?:-[a-z0-9]+)*-[0-9]{8}T[0-9]{6}Z-[a-f0-9-]{36}\.dbclutch$/),
}).refine(({ id, createdAtUTC, fileName }) => {
  const stamp = createdAtUTC.split(".")[0]?.replace(/[-:]/g, "");
  return fileName.endsWith(`-${stamp}Z-${id}.dbclutch`);
});

export const archiveListResultSchema = z.object({
  status: z.enum(Status),
  archives: z.array(archiveSchema),
});

export type BackupOperation = NonNullable<z.infer<typeof operationResultSchema>["operation"]>;
export type ArchiveSummary = z.infer<typeof archiveSchema>;
