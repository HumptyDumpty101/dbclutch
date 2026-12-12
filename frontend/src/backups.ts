import { Phase, Status } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/models";
import {
  CancelOperation,
  GetOperation,
  ListArchives,
  StartBackup,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/service";
import { Engine } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { Profile } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import { isMySQLFamily } from "./profiles";
import {
  archiveListResultSchema,
  backupInputSchema,
  operationResultSchema,
} from "./backups.schemas";
import type { ArchiveSummary, BackupOperation } from "./backups.schemas";
import type { BackupJob } from "./backups.types";
import { element } from "./dom";
import { openRestore } from "./restore";

const panel = element("backup-panel", HTMLElement);
const form = element("backup-form", HTMLFormElement);
const mysqlOptions = element("backup-mysql-options", HTMLDivElement);
const ddlPause = element("backup-ddl-pause", HTMLInputElement);
const mongoOptions = element("backup-mongodb-options", HTMLLabelElement);
const quiescence = element("backup-quiescence", HTMLInputElement);
const password = element("backup-password", HTMLInputElement);
const startButton = element("start-backup", HTMLButtonElement);
const editorNotice = element("backup-editor-notice", HTMLParagraphElement);
const notice = element("backup-notice", HTMLParagraphElement);
const activity = element("backup-activity", HTMLElement);
const sourceName = element("backup-source", HTMLParagraphElement);
const progress = element("backup-progress", HTMLParagraphElement);
const bytes = element("backup-bytes", HTMLParagraphElement);
const monitorNotice = element("backup-monitor-notice", HTMLParagraphElement);
const cancelButton = element("cancel-backup", HTMLButtonElement);
const history = element("backup-history", HTMLElement);
const historyStatus = element("backup-history-status", HTMLParagraphElement);
const archiveList = element("archive-list", HTMLUListElement);
const historyRetry = element("backup-history-retry", HTMLDivElement);
const reloadButton = element("reload-archives", HTMLButtonElement);

const pollInterval = 500;
const byteFormat = new Intl.NumberFormat();
const timeFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "medium",
  timeZone: "UTC",
});

const phaseMessages = {
  [Phase.PhaseQueued]: "Waiting to start…",
  [Phase.PhaseDiscovering]: "Checking the database and backup tools…",
  [Phase.PhaseWriting]: "Writing the backup archive…",
  [Phase.PhaseVerifying]: "Verifying the backup archive…",
  [Phase.PhasePublishing]: "Publishing the verified archive…",
  [Phase.PhaseCancelling]: "Cancelling backup…",
  [Phase.PhaseCompleted]: "Backup completed.",
  [Phase.PhaseFailed]: "Backup failed.",
  [Phase.PhaseCancelled]: "Backup cancelled.",
} satisfies Readonly<Record<BackupOperation["phase"], string>>;

const statusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.$zero]: "Could not start the backup. Try again.",
  [Status.StatusOK]: "Could not read the backup status. Check backup history.",
  [Status.StatusInvalid]: "Enter a valid password for the saved database.",
  [Status.StatusDDLPauseRequired]: "Confirm that schema changes are paused before starting the backup.",
  [Status.StatusQuiescenceRequired]: "Confirm that writes and schema changes are paused before starting the backup.",
  [Status.StatusNotFound]: "This backup operation is no longer available. Check backup history.",
  [Status.StatusBusy]: "A backup or restore is already running.",
  [Status.StatusProfileChanged]: "The saved database changed. Reopen dbclutch and try again.",
  [Status.StatusUnsupported]: "Backup requires a supported PostgreSQL 17 server and desktop platform.",
  [Status.StatusTools]: "The bundled PostgreSQL backup tools could not be verified.",
  [Status.StatusAuthentication]: "PostgreSQL rejected authentication. Check the saved username and password.",
  [Status.StatusTLS]: "TLS verification failed. Check the hostname and trusted certificate.",
  [Status.StatusConnection]: "Could not connect to PostgreSQL. Check the saved connection settings.",
  [Status.StatusVisibility]: "The saved database account lacks the access required for a complete backup.",
  [Status.StatusScope]: "This database contains objects that this version cannot back up.",
  [Status.StatusSource]: "Could not establish a consistent snapshot of the saved database.",
  [Status.StatusDump]: "The PostgreSQL dump failed.",
  [Status.StatusStorage]: "Could not save the archive. Check available storage and try again.",
  [Status.StatusIntegrity]: "Archive verification failed.",
  [Status.StatusLimit]: "The backup exceeded the archive size limit.",
  [Status.StatusCollision]: "An archive already uses the generated filename. Try again.",
  [Status.StatusRecovery]: "Restart dbclutch to reconcile the backup catalog, then check backup history.",
  [Status.StatusInterrupted]: "The backup was interrupted.",
  [Status.StatusTimeout]: "The backup timed out.",
  [Status.StatusCancelled]: "Backup cancelled.",
};

const mysqlStatusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.StatusUnsupported]: "Backup requires a supported Oracle MySQL 8.4 LTS server and desktop platform.",
  [Status.StatusTools]: "The bundled Oracle MySQL backup tools could not be verified.",
  [Status.StatusAuthentication]: "Oracle MySQL rejected authentication. Check the saved username and password.",
  [Status.StatusTLS]: "TLS verification failed. Check the hostname and saved public CA certificates.",
  [Status.StatusConnection]: "Could not connect to Oracle MySQL. Check the saved connection settings.",
  [Status.StatusVisibility]: "Ask your database administrator to verify the direct grants for backup and catalog access on this Oracle MySQL account.",
  [Status.StatusScope]: "Oracle MySQL backup requires InnoDB tables and excludes views, triggers, routines, and events.",
  [Status.StatusDump]: "The Oracle MySQL dump failed.",
};

const mariaDBStatusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.StatusUnsupported]: "Backup requires a supported MariaDB 11.4 LTS server and desktop platform.",
  [Status.StatusTools]: "The bundled MariaDB backup tools could not be verified.",
  [Status.StatusAuthentication]: "MariaDB rejected authentication. Check the saved username and password.",
  [Status.StatusTLS]: mysqlStatusMessages[Status.StatusTLS],
  [Status.StatusConnection]: "Could not connect to MariaDB. Check the saved connection settings.",
  [Status.StatusVisibility]: "Ask your database administrator to check the direct grants for backup and catalog access.",
  [Status.StatusScope]: "MariaDB backup requires ordinary InnoDB tables. Views, triggers, routines, events, sequences, and system-versioned tables are excluded.",
  [Status.StatusSource]: "Could not verify the MariaDB source identity. Check the administrator-provisioned instance marker.",
  [Status.StatusDump]: "The MariaDB dump failed.",
};

const mongoDBStatusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.StatusUnsupported]: "Backup requires standalone MongoDB 8.0 with stable FCV 8.0 and a supported desktop platform.",
  [Status.StatusTools]: "The bundled MongoDB backup tools could not be verified.",
  [Status.StatusAuthentication]: "MongoDB rejected authentication. Check the saved username, password, and authentication database.",
  [Status.StatusTLS]: "TLS verification failed. Check the hostname, public CA, and standalone server certificate.",
  [Status.StatusConnection]: "Could not connect to MongoDB. Check the saved connection settings.",
  [Status.StatusVisibility]: "Ask your database administrator to check the scoped MongoDB grants for backup and catalog access.",
  [Status.StatusScope]: "MongoDB backup supports ordinary collections with supported indexes and validators. Check the source catalog.",
  [Status.StatusSource]: "Could not verify the MongoDB source identity. Check the administrator-provisioned instance marker.",
  [Status.StatusDump]: "The MongoDB dump failed.",
};

let selected: Profile | undefined;
let savedProfiles: readonly Profile[] = [];
let view = 0;
let edited = false;
let editorBusy = false;
let historyRequest = 0;
let job: BackupJob = { state: "idle" };
let cancelPending = false;

function showNotice(message = "", kind = ""): void {
  notice.textContent = message;
  notice.dataset.kind = kind;
}

function backupStatusMessage(status: Status, source: Profile): string | undefined {
  const messages = source.engine === Engine.EngineMongoDB ? mongoDBStatusMessages :
    source.engine === Engine.EngineMariaDB ? mariaDBStatusMessages :
    source.engine === Engine.EngineMySQL ? mysqlStatusMessages : statusMessages;
  return messages[status] ?? statusMessages[status];
}

function syncControls(): void {
  const blocked = !selected || edited || editorBusy || job.state !== "idle";
  const mysql = Boolean(selected && isMySQLFamily(selected.engine));
  const mongodb = selected?.engine === Engine.EngineMongoDB;
  mysqlOptions.hidden = !mysql;
  ddlPause.disabled = blocked || !mysql;
  mongoOptions.hidden = !mongodb;
  quiescence.disabled = blocked || !mongodb;
  password.disabled = blocked;
  startButton.disabled = blocked || (mysql && !ddlPause.checked) || (mongodb && !quiescence.checked);
  const editorMessage = edited ? "Save connection changes before starting a backup." : "";
  if (editorNotice.textContent !== editorMessage) editorNotice.textContent = editorMessage;

  activity.hidden = job.state === "idle";
  sourceName.textContent = job.state === "idle" ? "" : job.source.profile.details.name;
  cancelButton.disabled = job.state !== "running" || cancelPending ||
    job.operation.phase === Phase.PhasePublishing || job.operation.phase === Phase.PhaseCancelling;
  archiveList.querySelectorAll("button").forEach((button) => {
    button.disabled = editorBusy || job.state !== "idle";
  });
}

function renderArchive(archive: ArchiveSummary, source: Profile): HTMLLIElement {
  const item = document.createElement("li");
  const filename = document.createElement("span");
  filename.className = "archive-filename";
  filename.textContent = archive.fileName;

  const metadata = document.createElement("div");
  metadata.className = "archive-metadata";
  const time = document.createElement("time");
  time.dateTime = archive.createdAtUTC;
  const milliseconds = archive.createdAtUTC.slice(0, 23);
  time.textContent = `${timeFormat.format(new Date(`${milliseconds}Z`))} UTC`;
  const size = document.createElement("span");
  size.textContent = `${byteFormat.format(archive.sizeBytes)} bytes`;
  metadata.append(time, size);
  const actions = document.createElement("div");
  actions.className = "archive-actions";
  const restoreButton = document.createElement("button");
  restoreButton.type = "button";
  restoreButton.className = "secondary-button";
  restoreButton.textContent = "Restore";
  restoreButton.setAttribute("aria-label", `Restore ${archive.fileName}`);
  restoreButton.disabled = editorBusy || job.state !== "idle";
  restoreButton.addEventListener("click", () => {
    if (selected?.id === source.id && !restoreButton.disabled) openRestore(archive, source, savedProfiles);
  });
  actions.append(restoreButton);
  item.append(filename, metadata, actions);
  return item;
}

async function loadHistory(profile: Profile): Promise<void> {
  const request = ++historyRequest;
  historyRetry.hidden = true;
  historyStatus.textContent = "Loading backup history…";
  try {
    const { status, archives } = archiveListResultSchema.parse(await ListArchives(profile.id));
    if (request !== historyRequest) return;
    if (status !== Status.StatusOK || archives.some((item) => item.profileId !== profile.id)) {
      throw new Error("Backup history could not be read.");
    }
    const items = document.createDocumentFragment();
    archives.forEach((archive) => items.append(renderArchive(archive, profile)));
    archiveList.replaceChildren(items);
    historyStatus.textContent = archives.length ? "" : "No backups for this database yet.";
  } catch {
    if (request !== historyRequest) return;
    archiveList.replaceChildren();
    historyStatus.textContent = "Could not load backup history.";
    historyRetry.hidden = false;
  }
}

export function setBackupProfile(profile: Profile | undefined, profiles: readonly Profile[]): void {
  selected = profile;
  savedProfiles = profiles;
  view++;
  historyRequest++;
  edited = false;
  ddlPause.checked = false;
  quiescence.checked = false;
  password.value = "";
  password.removeAttribute("aria-invalid");
  showNotice();
  panel.hidden = !profile;
  history.hidden = !profile;
  historyStatus.textContent = "";
  historyRetry.hidden = true;
  archiveList.replaceChildren();
  syncControls();
  if (profile) void loadHistory(profile);
}

export function setBackupEditorBusy(busy: boolean): void {
  editorBusy = busy;
  if (busy) password.value = "";
  syncControls();
}

export function markBackupEditorEdited(): void {
  if (!selected || edited) return;
  edited = true;
  ddlPause.checked = false;
  quiescence.checked = false;
  view++;
  password.value = "";
  password.removeAttribute("aria-invalid");
  showNotice();
  syncControls();
}

function setProgress(message: string): void {
  if (progress.textContent !== message) progress.textContent = message;
}

function setMonitorNotice(message = ""): void {
  if (monitorNotice.textContent !== message) monitorNotice.textContent = message;
}

function operationIsCurrent(id: string): boolean {
  return job.state === "running" && job.operation.id === id;
}

function applyOperation(operation: BackupOperation): void {
  if (job.state === "idle" || operation.profileId !== job.source.profile.id) return;
  if (job.state === "running" &&
      (operation.id !== job.operation.id || operation.sequence < job.operation.sequence)) return;

  const source = job.source;
  setMonitorNotice();
  const phase = operation.phase;
  if (phase === Phase.PhaseCompleted || phase === Phase.PhaseFailed || phase === Phase.PhaseCancelled) {
    job = { state: "idle" };
    if (view === source.view) {
      if (phase === Phase.PhaseFailed) {
        showNotice(backupStatusMessage(operation.status, source.profile) ?? "Backup failed.", "error");
      } else {
        showNotice(phaseMessages[phase], phase === Phase.PhaseCompleted ? "success" : "");
      }
    }
    if (phase === Phase.PhaseCompleted && selected?.id === source.profile.id) void loadHistory(selected);
  } else {
    job = { state: "running", source, operation };
    setProgress(phaseMessages[phase]);
    bytes.textContent = operation.writtenBytes > 0
      ? `${byteFormat.format(operation.writtenBytes)} bytes written`
      : "";
  }
  syncControls();
}

async function pollOperation(id: string): Promise<void> {
  if (!operationIsCurrent(id)) return;
  try {
    const { status, operation } = operationResultSchema.parse(await GetOperation(id));
    if (!operationIsCurrent(id)) return;
    if (status === Status.StatusOK && operation?.id === id) {
      applyOperation(operation);
    } else if (status === Status.StatusNotFound && job.state === "running") {
      if (view === job.source.view) showNotice(statusMessages[status], "error");
      job = { state: "idle" };
      syncControls();
    } else {
      setMonitorNotice("Backup progress is temporarily unavailable. Retrying…");
    }
  } catch {
    if (operationIsCurrent(id)) setMonitorNotice("Backup progress is temporarily unavailable. Retrying…");
  }
  // Schedule after the response so slow WebView calls cannot stack up.
  if (operationIsCurrent(id)) window.setTimeout(() => { void pollOperation(id); }, pollInterval);
}

function dispatchBackup(profile: Profile) {
  const input = backupInputSchema.safeParse({
    profileId: profile.id,
    revision: profile.revision,
    password: password.value,
    ddlPauseConfirmed: isMySQLFamily(profile.engine) && ddlPause.checked,
    quiescenceConfirmed: profile.engine === Engine.EngineMongoDB && quiescence.checked,
  });
  password.value = "";
  return input.success ? StartBackup(input.data) : undefined;
}

async function startBackup(): Promise<void> {
  if (!selected || startButton.disabled) return;
  const source = { profile: selected, view };
  password.removeAttribute("aria-invalid");
  showNotice();
  try {
    const pending = dispatchBackup(source.profile);
    if (!pending) {
      showNotice(statusMessages[Status.StatusInvalid], "error");
      password.setAttribute("aria-invalid", "true");
      password.focus();
      return;
    }
    ddlPause.checked = false;
    quiescence.checked = false;
    job = { state: "starting", source };
    setProgress("Starting backup…");
    setMonitorNotice();
    bytes.textContent = "";
    syncControls();
    const { status, operation } = operationResultSchema.parse(await pending);
    if (status === Status.StatusOK && operation?.profileId === source.profile.id) {
      applyOperation(operation);
      void pollOperation(operation.id);
      if (view === source.view && document.activeElement === document.body && !cancelButton.disabled) cancelButton.focus();
      return;
    }
    if (view === source.view) showNotice(backupStatusMessage(status, source.profile) ?? statusMessages[Status.$zero], "error");
  } catch {
    if (view === source.view) showNotice(statusMessages[Status.$zero], "error");
  }
  job = { state: "idle" };
  syncControls();
}

async function cancelBackup(): Promise<void> {
  if (job.state !== "running" || cancelButton.disabled) return;
  const { id } = job.operation;
  cancelPending = true;
  syncControls();
  try {
    const { status, operation } = operationResultSchema.parse(await CancelOperation(id));
    if (!operationIsCurrent(id)) return;
    if (status === Status.StatusOK && operation?.id === id) {
      applyOperation(operation);
    } else {
      setMonitorNotice("Could not request cancellation. Try again.");
    }
  } catch {
    if (operationIsCurrent(id)) setMonitorNotice("Could not request cancellation. Try again.");
  } finally {
    cancelPending = false;
    syncControls();
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  void startBackup();
});
password.addEventListener("input", () => {
  password.removeAttribute("aria-invalid");
  showNotice();
});
[ddlPause, quiescence].forEach((checkbox) => checkbox.addEventListener("input", () => {
  showNotice();
  syncControls();
}));
cancelButton.addEventListener("click", () => { void cancelBackup(); });
reloadButton.addEventListener("click", () => {
  if (selected) void loadHistory(selected);
});
