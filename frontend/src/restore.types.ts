import type { Profile } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { ArchiveSummary } from "./backups.schemas";
import type { RestoreOperation } from "./restore.schemas";

export interface RestoreSession {
  readonly archive: ArchiveSummary;
  readonly profiles: readonly Profile[];
  readonly source: Profile;
  state: RestoreState;
}

export type CancelIntent = "dismiss" | "change";
export type RestoreRequestState =
  | { readonly request: "none" }
  | { readonly request: "confirm"; readonly pending: boolean }
  | { readonly request: "cancel"; readonly intent: CancelIntent; readonly pending: boolean; readonly confirmed: boolean };

export type RestoreState =
  | { readonly step: "choose"; readonly destination?: Profile }
  | { readonly step: "starting"; readonly destination: Profile; readonly cancel?: CancelIntent }
  | {
    readonly step: "active";
    readonly destination: Profile;
    readonly operation: RestoreOperation;
    readonly action: RestoreRequestState;
  }
  | { readonly step: "result" };
