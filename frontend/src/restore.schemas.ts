import { z } from "zod";
import { OperationKind, Phase, RestoreOutcome, Status } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/models";
import { backupInputSchema, operationSchema, postgresPasswordLimit, terminalPhases } from "./backups.schemas";
import { serverVersionSchema } from "./profiles.schemas";

const revision = backupInputSchema.shape.revision;
const password = backupInputSchema.shape.password.refine(
  (value) => new TextEncoder().encode(value).length <= postgresPasswordLimit,
);

export const restoreInputSchema = z.object({
  archiveId: z.uuidv4(),
  targetProfileId: z.uuidv4(),
  targetRevision: revision,
  password,
});

export const restoreConfirmationSchema = z.object({
  operationId: z.uuidv4(),
  token: z.uuidv4(),
  trustSource: z.literal(true),
  exclusiveTarget: z.literal(true),
});

const restorePreviewSchema = z.object({
  token: z.uuidv4(),
  expiresAtUTC: z.iso.datetime(),
  archiveId: z.uuidv4(),
  sourceDatabase: z.string().min(1),
  targetProfileId: z.uuidv4(),
  targetRevision: revision,
  targetName: z.string().min(1),
  targetHost: z.string().min(1),
  targetPort: z.int().min(1).max(65535),
  targetDatabase: z.string().min(1),
  targetServerVersion: serverVersionSchema,
});

const restoreOperationSchema = operationSchema.extend({
  kind: z.literal(OperationKind.KindRestore),
  phase: z.enum([
    Phase.PhaseQueued, Phase.PhaseVerifying, Phase.PhaseCheckingTarget, Phase.PhaseAwaitingConfirmation,
    Phase.PhaseRestoring, Phase.PhaseCancelling, ...terminalPhases,
  ]),
  archiveId: z.uuidv4(),
  restoredBytes: z.int().nonnegative(),
  requiredBytes: z.int().nonnegative(),
  restorePreview: restorePreviewSchema.nullish(),
  restoreOutcome: z.enum(RestoreOutcome).exclude(["$zero"]).optional(),
  cleanupWarning: z.boolean().optional(),
}).refine(({ phase, restorePreview }) => (phase === Phase.PhaseAwaitingConfirmation) === Boolean(restorePreview));

export const restoreResultSchema = z.object({
  status: z.enum(Status),
  operation: restoreOperationSchema.nullish(),
});

export type RestoreOperation = z.infer<typeof restoreOperationSchema>;
export type RestorePreview = z.infer<typeof restorePreviewSchema>;
