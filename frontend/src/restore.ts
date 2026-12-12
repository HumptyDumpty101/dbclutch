import { Phase, RestoreOutcome, Status } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/models";
import { CancelOperation, ConfirmRestore, GetOperation, PrepareRestore } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/backups/service";
import { Engine } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { Profile } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { ArchiveSummary } from "./backups.schemas";
import { element } from "./dom";
import { isMySQLFamily, vendorNames } from "./profiles";
import { versionByVendor } from "./profiles.schemas";
import { restoreConfirmationSchema, restoreInputSchema, restoreResultSchema } from "./restore.schemas";
import type { RestoreOperation, RestorePreview } from "./restore.schemas";
import type { CancelIntent, RestoreSession } from "./restore.types";

const dialog = element("restore-dialog", HTMLDialogElement);
const archiveName = element("restore-archive", HTMLParagraphElement);
const form = element("restore-form", HTMLFormElement);
const search = element("restore-search", HTMLInputElement);
const options = element("restore-targets", HTMLUListElement);
const pickerStatus = element("restore-picker-status", HTMLParagraphElement);
const selected = element("restore-selected", HTMLParagraphElement);
const password = element("restore-password", HTMLInputElement);
const prepareButton = element("prepare-restore", HTMLButtonElement);
const previewPanel = element("restore-preview", HTMLElement);
const previewHeading = element("restore-preview-heading", HTMLHeadingElement);
const sourceDatabase = element("restore-source-database", HTMLElement);
const verifiedArchive = element("restore-verified-archive", HTMLElement);
const destinationLine = element("restore-destination", HTMLElement);
const expiry = element("restore-expiry", HTMLTimeElement);
const mysqlRisk = element("restore-mysql-risk", HTMLParagraphElement);
const mysqlAccount = element("restore-mysql-account", HTMLSpanElement);
const mongoInstance = element("restore-mongodb-instance", HTMLSpanElement);
const trustText = element("restore-trust-text", HTMLSpanElement);
const trustSource = element("restore-trust-source", HTMLInputElement);
const exclusiveTarget = element("restore-exclusive-target", HTMLInputElement);
const changeTargetButton = element("change-restore-target", HTMLButtonElement);
const confirmButton = element("confirm-restore", HTMLButtonElement);
const cancelButton = element("cancel-restore", HTMLButtonElement);
const progress = element("restore-progress", HTMLParagraphElement);
const bytes = element("restore-bytes", HTMLParagraphElement);
const notice = element("restore-notice", HTMLParagraphElement);
const cleanupWarning = element("restore-cleanup-warning", HTMLParagraphElement);

const pollInterval = 500;
const byteFormat = new Intl.NumberFormat();
const expiryFormat = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "numeric", second: "numeric", timeZoneName: "short" });
const unavailable = "Restore progress is temporarily unavailable. Retrying…";
const unknownOutcome = "The restore outcome is unknown. Inspect the destination before trying another restore.";
const possiblePartial = "The database may have applied part of the restore. Use a fresh empty destination for retry.";
const phaseMessages = {
  [Phase.PhaseQueued]: "Waiting to verify the archive…",
  [Phase.PhaseVerifying]: "Verifying the private archive copy…",
  [Phase.PhaseCheckingTarget]: "Checking the destination database…",
  [Phase.PhaseAwaitingConfirmation]: "Waiting for confirmation…",
  [Phase.PhaseRestoring]: "Restoring to the destination…",
  [Phase.PhaseCancelling]: "Waiting for PostgreSQL to finish cancelling…",
  [Phase.PhaseCompleted]: "",
  [Phase.PhaseFailed]: "",
  [Phase.PhaseCancelled]: "",
} satisfies Readonly<Record<RestoreOperation["phase"], string>>;

const statusMessages = {
  [Status.$zero]: "Could not prepare the restore. Try again.",
  [Status.StatusOK]: "Could not read the restore status.",
  [Status.StatusInvalid]: "Choose an eligible destination and enter a valid password.",
  [Status.StatusNotFound]: "The backup or restore operation is no longer available.",
  [Status.StatusBusy]: "A backup or restore is already running.",
  [Status.StatusProfileChanged]: "The saved destination changed. Reload saved databases and verify it again.",
  [Status.StatusUnsupported]: "This restore requires a compatible PostgreSQL 17 destination and supported desktop platform.",
  [Status.StatusTools]: "The bundled PostgreSQL restore tools could not be verified.",
  [Status.StatusAuthentication]: "PostgreSQL rejected the destination credentials. Check the saved username and password.",
  [Status.StatusTLS]: "TLS verification failed. Check the destination hostname and trusted certificate.",
  [Status.StatusConnection]: "Could not connect to the destination. Check its saved connection settings.",
  [Status.StatusVisibility]: "The destination account lacks the access needed to verify the database.",
  [Status.StatusScope]: "The archive or destination contains unsupported objects.",
  [Status.StatusSource]: "The archive’s source could not be verified.",
  [Status.StatusDump]: "The PostgreSQL archive could not be read.",
  [Status.StatusStorage]: "Could not prepare the private archive copy. Check local storage.",
  [Status.StatusIntegrity]: "Archive integrity verification failed.",
  [Status.StatusLimit]: "The restore exceeds the archive size limit.",
  [Status.StatusCollision]: "The archive could not be prepared.",
  [Status.StatusRecovery]: "Restart dbclutch to reconcile the backup catalog.",
  [Status.StatusInterrupted]: "Restore preparation was interrupted.",
  [Status.StatusTimeout]: "The restore timed out.",
  [Status.StatusCancelled]: "Restore cancelled.",
  [Status.StatusDDLPauseRequired]: "Could not prepare the restore. Try again.",
  [Status.StatusQuiescenceRequired]: "Could not prepare the restore. Try again.",
  [Status.StatusConfirmationRequired]: "Confirmation is no longer available. Cancel and verify again.",
  [Status.StatusConfirmationExpired]: "Confirmation expired. Verify the archive and destination again.",
  [Status.StatusTargetChanged]: "The destination changed after verification. Check it and verify again.",
  [Status.StatusTargetSource]: "This destination is the original source database. Choose a separate saved database.",
  [Status.StatusTargetOwner]: "Connect as the owner of the empty destination database.",
  [Status.StatusTargetReadOnly]: "The destination is read-only. Choose a writable database.",
  [Status.StatusTargetLocale]: "The destination’s encoding or collation is incompatible with the archive.",
  [Status.StatusTargetNotEmpty]: "The destination is not empty. Choose a separate, empty database.",
  [Status.StatusTargetBusy]: "Other sessions are using the destination. Use an exclusively controlled database.",
  [Status.StatusTargetIdentity]: "Could not verify the destination’s identity.",
  [Status.StatusSnapshotSpace]: "There is insufficient local storage for the private compressed archive copy.",
  [Status.StatusRestoreFailed]: "The native restore could not start.",
  [Status.StatusRestoreRolledBack]: "PostgreSQL rolled back the restore. No restore changes were committed.",
  [Status.StatusRestorePossiblePartial]: possiblePartial,
  [Status.StatusRestoreUnknown]: unknownOutcome,
} satisfies Readonly<Record<Status, string>>;

const mysqlStatusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.StatusUnsupported]: "This restore requires a compatible Oracle MySQL 8.4 LTS destination and supported desktop platform.",
  [Status.StatusTools]: "The bundled Oracle MySQL restore tools could not be verified.",
  [Status.StatusAuthentication]: "Oracle MySQL rejected the destination credentials. Check the saved username and password.",
  [Status.StatusTLS]: "TLS verification failed. Check the destination hostname and saved public CA certificates.",
  [Status.StatusVisibility]: "Use a dedicated Oracle MySQL account with direct grants for this destination and the required catalog checks.",
  [Status.StatusDump]: "The Oracle MySQL archive could not be read.",
  [Status.StatusTargetLocale]: "The destination’s character set, collation, or identifier case handling is incompatible with the archive.",
};

const mariaDBStatusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.StatusUnsupported]: "This restore requires a compatible MariaDB 11.4 LTS destination and supported desktop platform.",
  [Status.StatusTools]: "The bundled MariaDB restore tools could not be verified.",
  [Status.StatusAuthentication]: "MariaDB rejected the destination credentials. Check the saved username and password.",
  [Status.StatusTLS]: mysqlStatusMessages[Status.StatusTLS],
  [Status.StatusVisibility]: "Use a dedicated MariaDB account with direct grants for this destination and the required catalog checks.",
  [Status.StatusDump]: "The MariaDB archive could not be read.",
  [Status.StatusTargetIdentity]: "Could not verify the MariaDB destination’s identity. Check the administrator-provisioned instance marker.",
  [Status.StatusTargetSource]: "The destination has the same database and MariaDB instance identity as the backup source. Choose a separate database, or ask your administrator to check a cloned instance’s identity.",
  [Status.StatusTargetLocale]: mysqlStatusMessages[Status.StatusTargetLocale],
};

const mongoDBStatusMessages: Readonly<Partial<Record<Status, string>>> = {
  [Status.StatusUnsupported]: "Restore requires standalone MongoDB 8.0 with stable FCV 8.0 and a supported desktop platform.",
  [Status.StatusTools]: "The bundled MongoDB restore tools could not be verified.",
  [Status.StatusAuthentication]: "MongoDB rejected authentication. Check the saved username, password, and authentication database.",
  [Status.StatusTLS]: "TLS verification failed. Check the hostname, public CA, and standalone server certificate.",
  [Status.StatusVisibility]: "Use a dedicated MongoDB account with scoped grants for the destination and catalog checks.",
  [Status.StatusDump]: "The MongoDB archive could not be read.",
  [Status.StatusTargetIdentity]: "Could not verify the MongoDB destination’s identity. Check the administrator-provisioned instance marker.",
  [Status.StatusTargetSource]: "The destination has the source database name and MongoDB instance identity. Choose a separate database, or ask your administrator to check a cloned instance’s identity.",
};

let current: RestoreSession | undefined;

function restoreStatusMessage(status: Status, session: RestoreSession): string {
  const engine = session.source.engine;
  const messages = engine === Engine.EngineMongoDB ? mongoDBStatusMessages :
    engine === Engine.EngineMariaDB ? mariaDBStatusMessages :
    engine === Engine.EngineMySQL ? mysqlStatusMessages : statusMessages;
  return messages[status] ?? statusMessages[status];
}

function setText(element: HTMLElement, value: string): void {
  if (element.textContent !== value) element.textContent = value;
}

function showNotice(message = "", kind = ""): void {
  notice.dataset.kind = kind;
  setText(notice, message);
}

function endpointLabel(host: string, port: number): string {
  return `${host.includes(":") ? `[${host}]` : host}:${port}`;
}

function profileLabel(profile: Profile): string {
  const { host, port, database } = profile.details.endpoint;
  return `${profile.details.name} · ${database} · ${endpointLabel(host, port)}`;
}

function ineligibility(session: RestoreSession, profile: Profile): string {
  if (profile.id === session.archive.profileId) return "Original source profile. Choose a separate database.";
  if (profile.engine !== session.source.engine || profile.vendor !== session.source.vendor) {
    return "Incompatible database engine or vendor.";
  }
  return "";
}

function chooseDestination(session: RestoreSession, profile: Profile): void {
  if (session !== current || session.state.step !== "choose" || ineligibility(session, profile)) return;
  password.value = "";
  password.removeAttribute("aria-invalid");
  session.state = { step: "choose", destination: profile };
  showNotice();
  renderState(session);
}

function renderPicker(session: RestoreSession): void {
  if (session.state.step !== "choose") return;
  const destinationId = session.state.destination?.id;
  const terms = search.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matching = session.profiles.filter(({ details, vendor }) => {
    const { name, endpoint } = details;
    const fields = [name, endpoint.host, endpoint.database, vendorNames[vendor]].map((value) => value.toLowerCase());
    return terms.every((term) => fields.some((value) => value.includes(term)));
  });
  setText(pickerStatus, matching.length ? "" : "No saved databases match your search.");
  options.replaceChildren(...matching.map((profile) => {
    const { name, endpoint } = profile.details;
    const reason = ineligibility(session, profile);
    const item = document.createElement("li");
    const label = document.createElement("label");
    label.className = "restore-option";
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "restore-destination";
    radio.disabled = Boolean(reason);
    radio.checked = destinationId === profile.id;
    radio.addEventListener("change", () => {
      if (radio.checked) chooseDestination(session, profile);
    });
    const details = document.createElement("span");
    const title = document.createElement("span");
    title.textContent = name;
    const address = document.createElement("span");
    address.className = "hint";
    address.textContent = `${vendorNames[profile.vendor]} · ${endpoint.database} · ${endpointLabel(endpoint.host, endpoint.port)}`;
    details.append(title, address);
    if (reason) {
      const explanation = document.createElement("span");
      explanation.className = "restore-option-reason";
      explanation.textContent = reason;
      details.append(explanation);
    }
    label.append(radio, details);
    item.append(label);
    return item;
  }));
}

function clearPreview(): void {
  previewPanel.hidden = true;
  sourceDatabase.textContent = "";
  verifiedArchive.textContent = "";
  destinationLine.textContent = "";
  expiry.textContent = "";
  expiry.removeAttribute("datetime");
  trustSource.checked = false;
  exclusiveTarget.checked = false;
  confirmButton.disabled = true;
}

function setPreview(session: RestoreSession, preview: RestorePreview): void {
  const opening = previewPanel.hidden;
  const mongodb = session.source.engine === Engine.EngineMongoDB;
  const mayPartiallyApply = mongodb || isMySQLFamily(session.source.engine);
  mysqlRisk.hidden = !mayPartiallyApply;
  mysqlAccount.hidden = !mayPartiallyApply;
  mongoInstance.hidden = !mongodb;
  setText(trustText, mongodb ? "I trust this source and the data and collection definitions in its archive." : "I trust this source and the SQL in its archive.");
  const vendor = vendorNames[session.source.vendor];
  if (mayPartiallyApply) setText(mysqlRisk, `${vendor} can commit changes during restore. Failure or cancellation can leave changes in the destination. Retry only with a fresh, empty database.`);
  setText(sourceDatabase, preview.sourceDatabase);
  setText(verifiedArchive, session.archive.fileName);
  setText(destinationLine, `${preview.targetName} · ${preview.targetDatabase} · ${endpointLabel(preview.targetHost, preview.targetPort)} · ${vendor} ${preview.targetServerVersion}`);
  expiry.dateTime = preview.expiresAtUTC;
  setText(expiry, expiryFormat.format(new Date(preview.expiresAtUTC)));
  const expired = Date.now() >= Date.parse(preview.expiresAtUTC);
  confirmButton.disabled = expired || !trustSource.checked || !exclusiveTarget.checked;
  previewPanel.hidden = false;
  if (opening) previewHeading.focus();
}

function renderState(session: RestoreSession): void {
  const state = session.state;
  if (state.step !== "result") setText(cleanupWarning, "");
  form.hidden = state.step !== "choose";
  const isChoosing = state.step === "choose";
  password.disabled = !isChoosing || !state.destination;
  prepareButton.disabled = password.disabled;
  if (isChoosing) {
    setText(selected, state.destination ? `Selected destination: ${profileLabel(state.destination)}` : "");
  }
  const preview = state.step === "active" && state.action.request === "none" ? state.operation.restorePreview : undefined;
  if (preview) setPreview(session, preview);
  else clearPreview();
  archiveName.hidden = Boolean(preview);

  const cancelling = (state.step === "starting" && Boolean(state.cancel)) ||
    (state.step === "active" && (state.operation.phase === Phase.PhaseCancelling ||
      (state.action.request === "cancel" && state.action.pending)));
  const confirming = state.step === "active" && state.action.request === "confirm" && state.action.pending;
  cancelButton.disabled = cancelling || confirming;
  setText(cancelButton, state.step === "result" ? "Close" : state.step === "choose" ? "Cancel" : "Cancel restore");
  if (state.step === "active") {
    const { operation } = state;
    const checkingConfirmation = operation.phase === Phase.PhaseAwaitingConfirmation && !preview;
    setText(progress, cancelling ? "Cancelling restore…" :
      checkingConfirmation ? "Checking confirmation status…" : phaseMessages[operation.phase]);
    setText(bytes, operation.restoredBytes ? `${byteFormat.format(operation.restoredBytes)} bytes sent to ${vendorNames[state.destination.vendor]}` : "");
  } else {
    setText(progress, state.step === "starting" ? (cancelling ? "Cancelling restore…" : "Starting verification…") : "");
    setText(bytes, "");
  }
}

function resetPicker(session: RestoreSession): void {
  session.state = { step: "choose" };
  search.value = "";
  password.value = "";
  password.removeAttribute("aria-invalid");
  showNotice();
  renderState(session);
  renderPicker(session);
  search.focus();
}

export function openRestore(archive: ArchiveSummary, source: Profile, profiles: readonly Profile[]): void {
  if (current || archive.profileId !== source.id) return;
  current = { archive, source, profiles, state: { step: "choose" } };
  archiveName.textContent = archive.fileName;
  resetPicker(current);
  dialog.showModal();
  search.focus();
}

function closeRestore(): void {
  current = undefined;
  password.value = "";
  password.removeAttribute("aria-invalid");
  search.value = "";
  options.replaceChildren();
  selected.textContent = "";
  archiveName.textContent = "";
  clearPreview();
  showNotice();
  setText(cleanupWarning, "");
  dialog.close();
}

function finish(session: RestoreSession, message: string, kind = "error"): void {
  session.state = { step: "result" };
  password.value = "";
  search.value = "";
  options.replaceChildren();
  selected.textContent = "";
  renderState(session);
  showNotice(message, kind);
  cancelButton.focus();
}

function finishOperation(session: RestoreSession, operation: RestoreOperation): void {
  const state = session.state;
  if (state.step !== "active") return;
  if (operation.restoreOutcome === RestoreOutcome.RestoreNotStarted &&
      operation.phase === Phase.PhaseCancelled && state.action.request === "cancel" && !operation.cleanupWarning) {
    if (state.action.intent === "change") resetPicker(session);
    else closeRestore();
    return;
  }

  const destination = profileLabel(state.destination);
  const mayPartiallyApply = state.destination.engine === Engine.EngineMongoDB || isMySQLFamily(state.destination.engine);
  const partialMessage = mayPartiallyApply
    ? `${vendorNames[state.destination.vendor]} may have applied part of the restore. Use a fresh empty destination for retry.`
    : possiblePartial;
  setText(cleanupWarning, mayPartiallyApply && operation.cleanupWarning
    ? "Temporary restore files may remain. Restart dbclutch to retry cleanup."
    : "");
  if (operation.status === Status.StatusRestorePossiblePartial) {
    finish(session, `${partialMessage} Destination: ${destination}.`);
    return;
  }
  switch (operation.restoreOutcome) {
    case RestoreOutcome.RestoreApplied: {
      const cleanup = !mayPartiallyApply && operation.cleanupWarning ? " Restart dbclutch to clear temporary restore files." : "";
      finish(session, `Restore applied to ${destination}.${cleanup}`, "success");
      return;
    }
    case RestoreOutcome.RestoreRolledBack:
      finish(session, `${statusMessages[Status.StatusRestoreRolledBack]} Destination: ${destination}.`);
      return;
    case RestoreOutcome.RestorePossiblePartial:
      finish(session, `${partialMessage} Destination: ${destination}.`);
      return;
    case RestoreOutcome.RestoreUnknown:
    case undefined:
      finish(session, `${unknownOutcome} Destination: ${destination}.`);
      return;
    case RestoreOutcome.RestoreNotStarted: {
      const space = operation.status === Status.StatusSnapshotSpace && operation.requiredBytes
        ? ` Free at least ${byteFormat.format(operation.requiredBytes)} bytes on the local dbclutch storage volume.`
        : "";
      finish(session, `${restoreStatusMessage(operation.status, session)}${space}`, operation.phase === Phase.PhaseCancelled ? "" : "error");
      return;
    }
    default: {
      const unexpected: never = operation.restoreOutcome;
      throw new Error(`Unexpected restore outcome: ${unexpected}`);
    }
  }
}

function operationMatches(session: RestoreSession, destination: Profile, operation: RestoreOperation): boolean {
  const preview = operation.restorePreview;
  const endpoint = destination.details.endpoint;
  const versionSchema = versionByVendor[destination.vendor];
  return operation.archiveId === session.archive.id && operation.profileId === destination.id &&
    (!preview || (preview.archiveId === session.archive.id && preview.targetProfileId === destination.id &&
      preview.targetRevision === destination.revision && preview.targetName === destination.details.name &&
      preview.targetHost === endpoint.host && preview.targetPort === endpoint.port && preview.targetDatabase === endpoint.database &&
      versionSchema.safeParse(preview.targetServerVersion).success));
}

function applyOperation(session: RestoreSession, operation: RestoreOperation): void {
  const state = session.state;
  if (state.step !== "active" || operation.id !== state.operation.id || operation.sequence < state.operation.sequence) return;
  const phase = operation.phase;
  if (phase === Phase.PhaseCompleted || phase === Phase.PhaseFailed || phase === Phase.PhaseCancelled) {
    finishOperation(session, operation);
    return;
  }
  session.state = { ...state, operation: state.action.request === "none" ? operation : { ...operation, restorePreview: undefined } };
  renderState(session);
}

function isActive(session: RestoreSession, id: string): boolean {
  return session === current && session.state.step === "active" && session.state.operation.id === id;
}

async function pollRestore(session: RestoreSession, id: string): Promise<void> {
  if (!isActive(session, id)) return;
  try {
    const { status, operation } = restoreResultSchema.parse(await GetOperation(id));
    if (!isActive(session, id) || session.state.step !== "active") return;
    const { action, destination } = session.state;
    if (status === Status.StatusOK && operation?.id === id && operationMatches(session, destination, operation)) {
      if (notice.textContent === unavailable) showNotice();
      applyOperation(session, operation);
    } else if (status === Status.StatusNotFound) {
      const confirmationSent = action.request === "confirm" || (action.request === "cancel" && action.confirmed);
      finish(session, confirmationSent ? `${unknownOutcome} Destination: ${profileLabel(destination)}.` : statusMessages[status]);
    } else {
      showNotice(unavailable);
    }
  } catch {
    if (isActive(session, id)) showNotice(unavailable);
  }
  // A slow bridge response must not queue overlapping status calls.
  if (isActive(session, id)) window.setTimeout(() => { void pollRestore(session, id); }, pollInterval);
}

function dispatchPrepare(session: RestoreSession, destination: Profile) {
  const input = restoreInputSchema.safeParse({
    archiveId: session.archive.id,
    targetProfileId: destination.id,
    targetRevision: destination.revision,
    password: password.value,
  });
  password.value = "";
  return input.success ? PrepareRestore(input.data) : undefined;
}

async function prepareRestore(): Promise<void> {
  const session = current;
  if (!session || session.state.step !== "choose") return;
  const destination = session.state.destination;
  if (!destination || ineligibility(session, destination)) return;
  showNotice();
  try {
    const pending = dispatchPrepare(session, destination);
    if (!pending) {
      showNotice(statusMessages[Status.StatusInvalid], "error");
      password.setAttribute("aria-invalid", "true");
      password.focus();
      return;
    }
    session.state = { step: "starting", destination };
    renderState(session);
    cancelButton.focus();
    const { status, operation } = restoreResultSchema.parse(await pending);
    if (current !== session || session.state.step !== "starting") return;
    const intent = session.state.cancel;
    if (status === Status.StatusOK && operation && operationMatches(session, destination, operation)) {
      session.state = { step: "active", destination, operation, action: { request: "none" } };
      if (intent) void cancelRestore(intent);
      else applyOperation(session, operation);
      void pollRestore(session, operation.id);
      return;
    }
    if (intent) closeRestore();
    else finish(session, restoreStatusMessage(status, session));
  } catch {
    if (current === session) finish(session, statusMessages[Status.$zero]);
  }
}

async function confirmRestore(): Promise<void> {
  const session = current;
  if (!session || session.state.step !== "active") return;
  const state = session.state;
  const preview = state.operation.restorePreview;
  if (state.action.request !== "none" || !preview || confirmButton.disabled) return;
  if (Date.now() >= Date.parse(preview.expiresAtUTC)) {
    renderState(session);
    showNotice(statusMessages[Status.StatusConfirmationExpired], "error");
    return;
  }
  const { id } = state.operation;
  const input = restoreConfirmationSchema.safeParse({
    operationId: id,
    token: preview.token,
    trustSource: trustSource.checked,
    exclusiveTarget: exclusiveTarget.checked,
  });
  if (!input.success) return;
  session.state = { ...state, operation: { ...state.operation, restorePreview: undefined }, action: { request: "confirm", pending: true } };
  showNotice();
  renderState(session);
  try {
    const { status, operation } = restoreResultSchema.parse(await ConfirmRestore(input.data));
    if (!isActive(session, id)) return;
    if (status === Status.StatusOK && operation?.id === id && operationMatches(session, state.destination, operation)) {
      applyOperation(session, operation);
    } else {
      showNotice(restoreStatusMessage(status, session), "error");
    }
  } catch {
    if (isActive(session, id)) showNotice("Could not confirm the request status. Checking restore progress…");
  } finally {
    if (isActive(session, id) && session.state.step === "active" && session.state.action.request === "confirm") {
      session.state = { ...session.state, action: { request: "confirm", pending: false } };
      renderState(session);
      if (document.activeElement === dialog || !dialog.contains(document.activeElement)) cancelButton.focus();
    }
  }
}

async function cancelRestore(intent: CancelIntent): Promise<void> {
  const session = current;
  if (!session) return;
  const state = session.state;
  if (state.step === "choose" || state.step === "result") {
    closeRestore();
    return;
  }
  if (state.step === "starting") {
    if (state.cancel) return;
    session.state = { ...state, cancel: intent };
    renderState(session);
    return;
  }
  if (state.operation.phase === Phase.PhaseCancelling ||
      (state.action.request !== "none" && state.action.pending)) return;
  const { id } = state.operation;
  const confirmed = state.action.request === "confirm" || (state.action.request === "cancel" && state.action.confirmed);
  session.state = {
    ...state,
    operation: { ...state.operation, restorePreview: undefined },
    action: { request: "cancel", intent, pending: true, confirmed },
  };
  showNotice();
  renderState(session);
  try {
    const { status, operation } = restoreResultSchema.parse(await CancelOperation(id));
    if (!isActive(session, id)) return;
    if (status === Status.StatusOK && operation?.id === id && operationMatches(session, state.destination, operation)) {
      applyOperation(session, operation);
    } else {
      showNotice("Could not request cancellation. Check restore progress or try cancelling again.", "error");
    }
  } catch {
    if (isActive(session, id)) showNotice("Could not request cancellation. Check restore progress or try cancelling again.", "error");
  } finally {
    if (isActive(session, id) && session.state.step === "active" && session.state.action.request === "cancel") {
      session.state = { ...session.state, action: { ...session.state.action, pending: false } };
      renderState(session);
    }
  }
}

search.addEventListener("input", () => {
  if (current) renderPicker(current);
});
password.addEventListener("input", () => {
  password.removeAttribute("aria-invalid");
  showNotice();
});
form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (document.activeElement !== search) void prepareRestore();
});
[trustSource, exclusiveTarget].forEach((checkbox) => checkbox.addEventListener("input", () => {
  if (current) renderState(current);
}));
confirmButton.addEventListener("click", () => { void confirmRestore(); });
changeTargetButton.addEventListener("click", () => { void cancelRestore("change"); });
cancelButton.addEventListener("click", () => { void cancelRestore("dismiss"); });
dialog.addEventListener("cancel", (event) => {
  event.preventDefault();
  void cancelRestore("dismiss");
});
