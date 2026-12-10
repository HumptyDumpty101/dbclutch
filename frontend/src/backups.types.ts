import type { Profile } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { BackupOperation } from "./backups.schemas";

interface BackupSource {
  readonly profile: Profile;
  readonly view: number;
}

export type BackupJob =
  | { readonly state: "idle" }
  | { readonly state: "starting"; readonly source: BackupSource }
  | { readonly state: "running"; readonly source: BackupSource; readonly operation: BackupOperation };
