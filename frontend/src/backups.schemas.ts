import { z } from "zod";
import { OperationKind, Phase, Status } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/models";

export const postgresPasswordLimit = 4096;
export const backupInputSchema = z.object({
  profileId: z.uuidv4(),
  revision: z.int().min(1).max(2 ** 31 - 1),
  password: z.string().min(1).max(postgresPasswordLimit).refine((value) => !/[\x00\r\n]/.test(value)),
  ddlPauseConfirmed: z.boolean(),
  quiescenceConfirmed: z.boolean(),
});

export const operationSchema = z.object({
  id: z.uuidv4(),
  profileId: z.uuidv4(),
  sequence: z.int().positive(),
  archiveId: z.uuidv4().optional(),
  status: z.enum(Status).exclude(["$zero"]),
});

export const terminalPhases = [Phase.PhaseCompleted, Phase.PhaseFailed, Phase.PhaseCancelled] as const;

export const operationResultSchema = z.object({
  status: z.enum(Status),
  operation: operationSchema.extend({
    kind: z.literal(OperationKind.KindBackup),
    phase: z.enum([
      Phase.PhaseQueued, Phase.PhaseDiscovering, Phase.PhaseWriting, Phase.PhaseVerifying,
      Phase.PhasePublishing, Phase.PhaseCancelling, ...terminalPhases,
    ]),
    writtenBytes: z.int().nonnegative(),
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
