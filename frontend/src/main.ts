import "./styles.css";
import {
  ListProfiles,
  SaveProfile,
  TestConnection,
  TestMariaDBConnection,
  TestMongoDBConnection,
  TestMySQLConnection,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/service";
import { ConnectionStatus, Engine, TLSMode, Vendor } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { Endpoint, FieldError, Profile, SaveInput } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import { isMySQLFamily, vendorNames } from "./profiles";
import { engineSchema, profilesSchema, saveResultSchema, testResultSchema, tlsSchema, versionByVendor } from "./profiles.schemas";
import { markBackupEditorEdited, setBackupEditorBusy, setBackupProfile } from "./backups";
import { element } from "./dom";

const heading = element("editor-heading", HTMLHeadingElement);
const engineLabel = element("editor-engine", HTMLSpanElement);
const engineDescription = element("engine-description", HTMLParagraphElement);
const catalogState = element("catalog-state", HTMLParagraphElement);
const profileCount = element("profile-count", HTMLSpanElement);
const profileList = element("profile-list", HTMLUListElement);
const form = element("profile-form", HTMLFormElement);
const fields = element("profile-fields", HTMLFieldSetElement);
const newButton = element("new-profile", HTMLButtonElement);
const reloadButton = element("reload-profiles", HTMLButtonElement);
const saveButton = element("save-profile", HTMLButtonElement);
const testButton = element("test-connection", HTMLButtonElement);
const notice = element("operation-status", HTMLDivElement);
const validationErrors = element("validation-errors", HTMLUListElement);
const tlsDescription = element("tls-description", HTMLParagraphElement);
const caField = element("mysql-ca-field", HTMLLabelElement);
const authField = element("mongodb-auth-field", HTMLLabelElement);

const controls = {
  engine: element("engine", HTMLSelectElement),
  name: element("name", HTMLInputElement),
  host: element("host", HTMLInputElement),
  port: element("port", HTMLInputElement),
  database: element("database", HTMLInputElement),
  username: element("username", HTMLInputElement),
  authDatabase: element("authDatabase", HTMLInputElement),
  tlsMode: element("tlsMode", HTMLSelectElement),
  caPem: element("caPem", HTMLTextAreaElement),
  password: element("password", HTMLInputElement),
};

const controlsById: ReadonlyMap<string, HTMLElement> = new Map(Object.entries(controls));
const engineSettings = {
  [Engine.EnginePostgreSQL]: { vendor: Vendor.VendorPostgreSQL, test: TestConnection, defaultPort: 5432, databaseLength: 63, usernameLength: 63 },
  [Engine.EngineMySQL]: { vendor: Vendor.VendorOracle, test: TestMySQLConnection, defaultPort: 3306, databaseLength: 64, usernameLength: 32 },
  [Engine.EngineMariaDB]: { vendor: Vendor.VendorMariaDB, test: TestMariaDBConnection, defaultPort: 3306, databaseLength: 64, usernameLength: 32 },
  [Engine.EngineMongoDB]: { vendor: Vendor.VendorMongoDB, test: TestMongoDBConnection, defaultPort: 27017, databaseLength: 63, usernameLength: 63 },
} as const;
const defaultEndpoint = {
  host: "",
  port: engineSettings[Engine.EnginePostgreSQL].defaultPort,
  database: "",
  username: "",
  tlsMode: TLSMode.TLSVerifyFull,
} satisfies Endpoint;

const connectionMessages = {
  [ConnectionStatus.$zero]: "Could not test the connection. Try again.",
  [ConnectionStatus.ConnectionOK]: "Connected.",
  [ConnectionStatus.ConnectionInvalid]: "Check the connection fields and enter the password again.",
  [ConnectionStatus.ConnectionAuth]: "PostgreSQL rejected authentication. Check the username and password.",
  [ConnectionStatus.ConnectionTLS]: "TLS verification failed. Check the hostname and trusted certificate.",
  [ConnectionStatus.ConnectionDatabase]: "PostgreSQL could not find the requested database.",
  [ConnectionStatus.ConnectionVersion]: "This connection requires a PostgreSQL 17 server.",
  [ConnectionStatus.ConnectionIdentity]: "Could not verify the MariaDB instance identity. Ask your database administrator to check the instance marker and the account’s read grant.",
  [ConnectionStatus.ConnectionTimeout]: "The connection timed out. Check the host and port.",
  [ConnectionStatus.ConnectionUnavailable]: "Could not connect to PostgreSQL. Check the server and connection settings.",
  [ConnectionStatus.ConnectionBusy]: "A connection test is running. Try again shortly.",
} satisfies Readonly<Record<ConnectionStatus, string>>;

const mysqlConnectionMessages: Readonly<Partial<Record<ConnectionStatus, string>>> = {
  [ConnectionStatus.ConnectionAuth]: "Oracle MySQL rejected authentication. Check the username and password.",
  [ConnectionStatus.ConnectionTLS]: "TLS verification failed. Check the hostname and saved public CA certificates.",
  [ConnectionStatus.ConnectionDatabase]: "Oracle MySQL could not find the requested database.",
  [ConnectionStatus.ConnectionVersion]: "This connection requires an Oracle MySQL 8.4 LTS server.",
  [ConnectionStatus.ConnectionUnavailable]: "Could not connect to Oracle MySQL. Check the server and connection settings.",
};

const mariaDBConnectionMessages: Readonly<Partial<Record<ConnectionStatus, string>>> = {
  [ConnectionStatus.ConnectionAuth]: "MariaDB rejected authentication. Check the username and password.",
  [ConnectionStatus.ConnectionTLS]: mysqlConnectionMessages[ConnectionStatus.ConnectionTLS],
  [ConnectionStatus.ConnectionDatabase]: "MariaDB could not find the requested database.",
  [ConnectionStatus.ConnectionVersion]: "This connection requires a MariaDB 11.4 LTS server.",
  [ConnectionStatus.ConnectionUnavailable]: "Could not connect to MariaDB. Check the server and connection settings.",
};

const mongoDBConnectionMessages: Readonly<Partial<Record<ConnectionStatus, string>>> = {
  [ConnectionStatus.ConnectionAuth]: "MongoDB rejected authentication. Check the username, password, and authentication database.",
  [ConnectionStatus.ConnectionTLS]: "TLS verification failed. Check the hostname, public CA, and standalone server certificate.",
  [ConnectionStatus.ConnectionDatabase]: "MongoDB could not verify the requested database. Check the database name and account grants.",
  [ConnectionStatus.ConnectionVersion]: "This connection requires a standalone MongoDB 8.0 server with stable FCV 8.0.",
  [ConnectionStatus.ConnectionIdentity]: "Could not verify the MongoDB instance identity. Ask your database administrator to check the instance marker and the account’s read grant.",
  [ConnectionStatus.ConnectionUnavailable]: "Could not connect to MongoDB. Check the server and connection settings.",
};

let savedProfiles: readonly Profile[] = [];
let selected: Profile | undefined;
let portEdited = false;

function setNotice(message = "", kind = ""): void {
  notice.textContent = message;
  notice.dataset.kind = kind;
}

function clearFeedback(): void {
  form.querySelectorAll("[aria-invalid]").forEach((input) => input.removeAttribute("aria-invalid"));
  validationErrors.replaceChildren();
  setNotice();
}

function showErrors(errors: readonly FieldError[]): void {
  validationErrors.replaceChildren(...errors.map(({ field, message }) => {
    controlsById.get(field)?.setAttribute("aria-invalid", "true");
    const item = document.createElement("li");
    item.textContent = message;
    return item;
  }));
  controlsById.get(errors[0]?.field ?? "")?.focus();
}

function setBusy(busy: boolean): void {
  setBackupEditorBusy(busy);
  fields.disabled = busy;
  newButton.disabled = busy;
  reloadButton.disabled = busy;
  profileList.querySelectorAll("button").forEach((button) => { button.disabled = busy; });
}

function renderProfiles(): void {
  profileCount.textContent = String(savedProfiles.length);
  catalogState.textContent = savedProfiles.length === 0 ? "No saved databases yet." : "";
  profileList.replaceChildren(...savedProfiles.map((profile) => {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "profile-button";
    button.setAttribute("aria-current", String(profile.id === selected?.id));

    const name = document.createElement("span");
    name.className = "profile-name";
    name.textContent = name.title = profile.details.name;

    const { database, host, port, username } = profile.details.endpoint;
    const databaseDetails = document.createElement("span");
    databaseDetails.className = "profile-meta";
    databaseDetails.textContent = databaseDetails.title = `${vendorNames[profile.vendor]} · ${database} · ${username}`;

    const address = document.createElement("span");
    address.className = "profile-meta";
    const displayHost = host.includes(":") ? `[${host}]` : host;
    address.textContent = address.title = `${displayHost}:${port}`;

    button.append(name, databaseDetails, address);
    button.addEventListener("click", () => {
      if (profile.id !== selected?.id) {
        openProfile(profile);
        heading.focus();
      }
    });
    item.append(button);
    return item;
  }));
}

function syncEngineControls(engine: keyof typeof engineSettings): void {
  const mongodb = engine === Engine.EngineMongoDB;
  const needsCA = mongodb || isMySQLFamily(engine);
  const settings = engineSettings[engine];
  const name = vendorNames[settings.vendor];
  engineLabel.textContent = controls.engine.selectedOptions.item(0)?.textContent ?? name;
  controls.database.placeholder = needsCA ? "e.g. reporting" : "postgres";
  controls.database.maxLength = settings.databaseLength;
  controls.username.maxLength = settings.usernameLength;
  const localOnly = controls.tlsMode.querySelector(`option[value="${TLSMode.TLSLocalOnly}"]`);
  if (localOnly instanceof HTMLOptionElement) {
    localOnly.disabled = needsCA;
    localOnly.hidden = needsCA;
  }
  if (needsCA) controls.tlsMode.value = TLSMode.TLSVerifyFull;
  tlsDescription.textContent = needsCA
    ? `${name} requires verification of the server certificate and hostname.`
    : "Uses system-trusted certificates. Unencrypted mode requires a loopback IP.";
  caField.hidden = !needsCA;
  controls.caPem.disabled = !needsCA;
  controls.caPem.required = needsCA;
  authField.hidden = !mongodb;
  controls.authDatabase.disabled = !mongodb;
  controls.authDatabase.required = mongodb;
}

function openProfile(profile?: Profile): void {
  selected = profile;
  portEdited = false;
  const engine = engineSchema.parse(profile?.engine ?? Engine.EnginePostgreSQL);
  const endpoint = profile?.details.endpoint ?? defaultEndpoint;
  heading.textContent = profile?.details.name ?? "Add database";
  controls.engine.value = engine;
  controls.engine.disabled = Boolean(profile);
  engineDescription.hidden = !profile;
  controls.name.value = profile?.details.name ?? "";
  controls.host.value = endpoint.host;
  controls.port.value = String(endpoint.port);
  controls.database.value = endpoint.database;
  controls.username.value = endpoint.username;
  controls.authDatabase.value = profile?.details.endpoint.authDatabase ?? "";
  controls.tlsMode.value = endpoint.tlsMode;
  controls.caPem.value = profile?.details.endpoint.caPem ?? "";
  syncEngineControls(engine);
  controls.password.value = "";
  setBackupProfile(profile, savedProfiles);
  clearFeedback();
  reloadButton.hidden = true;
  renderProfiles();
}

function readEndpoint(engine: Engine): Endpoint {
  const mongodb = engine === Engine.EngineMongoDB;
  const needsCA = mongodb || isMySQLFamily(engine);
  return {
    host: controls.host.value,
    port: Number.isInteger(controls.port.valueAsNumber) ? controls.port.valueAsNumber : 0,
    database: controls.database.value,
    username: controls.username.value,
    tlsMode: needsCA ? TLSMode.TLSVerifyFull : tlsSchema.parse(controls.tlsMode.value),
    ...(needsCA ? { caPem: controls.caPem.value } : {}),
    ...(mongodb ? { authDatabase: controls.authDatabase.value } : {}),
  };
}

async function loadProfiles(): Promise<void> {
  setBusy(true);
  catalogState.textContent = "Loading saved databases…";
  try {
    savedProfiles = profilesSchema.parse(await ListProfiles());
    const current = savedProfiles.find((profile) => profile.id === selected?.id);
    openProfile(current ?? savedProfiles[0]);
    setBusy(false);
  } catch {
    catalogState.textContent = "Could not load saved databases.";
    reloadButton.hidden = false;
    reloadButton.disabled = false;
  }
}

async function saveProfile(): Promise<void> {
  clearFeedback();
  controls.password.value = "";
  setBusy(true);
  setNotice("Saving database…");

  try {
    const engine = engineSchema.parse(controls.engine.value);
    const input: SaveInput = {
      id: selected?.id ?? "",
      revision: selected?.revision ?? 0,
      engine,
      vendor: engineSettings[engine].vendor,
      details: {
        endpoint: readEndpoint(engine),
        name: controls.name.value,
      },
    };
    const result = saveResultSchema.parse(await SaveProfile(input));
    setBusy(false);
    if (result.profile) {
      const saved = result.profile;
      savedProfiles = [...savedProfiles.filter(({ id }) => id !== saved.id), saved]
        .sort((a, b) => a.details.name.localeCompare(b.details.name));
      openProfile(saved);
      setNotice("Database saved.", "success");
      saveButton.focus();
    } else if (result.errors?.length) {
      setNotice("Review the connection settings.", "error");
      showErrors(result.errors);
      if (result.errors.some(({ field }) => field === "profile")) {
        reloadButton.hidden = false;
        reloadButton.focus();
      }
    } else {
      setNotice("Could not save the database. Try again.", "error");
      saveButton.focus();
    }
  } catch {
    setBusy(false);
    setNotice("Could not save the database. Try again.", "error");
    saveButton.focus();
  }
}

async function testConnection(): Promise<void> {
  clearFeedback();
  setBusy(true);
  setNotice("Testing connection…");

  try {
    const engine = engineSchema.parse(controls.engine.value);
    const { vendor, test } = engineSettings[engine];
    const pending = test(readEndpoint(engine), controls.password.value);
    controls.password.value = "";
    const result = testResultSchema.parse(await pending);
    setBusy(false);
    if (result.status === ConnectionStatus.ConnectionOK) {
      const version = versionByVendor[vendor].parse(result.serverVersion);
      setNotice(`Connected to ${vendorNames[vendor]} ${version}.`, "success");
      testButton.focus();
    } else {
      const messages = engine === Engine.EngineMongoDB ? mongoDBConnectionMessages :
        engine === Engine.EngineMariaDB ? mariaDBConnectionMessages :
        engine === Engine.EngineMySQL ? mysqlConnectionMessages : connectionMessages;
      const message = messages[result.status] ?? connectionMessages[result.status];
      setNotice(message, "error");
      if (result.errors?.length) {
        showErrors(result.errors);
      } else {
        controls.password.focus();
      }
    }
  } catch {
    controls.password.value = "";
    setBusy(false);
    setNotice("Could not test the connection. Try again.", "error");
    testButton.focus();
  }
}

newButton.addEventListener("click", () => {
  openProfile();
  controls.name.focus();
});
reloadButton.addEventListener("click", () => { void loadProfiles(); });
testButton.addEventListener("click", () => { void testConnection(); });
form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!fields.disabled) {
    void saveProfile();
  }
});
form.addEventListener("input", (event) => {
  clearFeedback();
  if (event.target !== controls.password) {
    controls.password.value = "";
    markBackupEditorEdited();
  }
});
controls.engine.addEventListener("change", () => {
  const engine = engineSchema.parse(controls.engine.value);
  if (!portEdited) controls.port.value = String(engineSettings[engine].defaultPort);
  syncEngineControls(engine);
});
controls.port.addEventListener("input", () => { portEdited = true; });
controls.password.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.isComposing) {
    event.preventDefault();
    void testConnection();
  }
});
void loadProfiles();
