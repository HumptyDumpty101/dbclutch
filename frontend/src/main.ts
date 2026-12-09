import "./styles.css";
import {
  ListProfiles,
  SaveProfile,
  TestConnection,
} from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/service";
import { ConnectionStatus, TLSMode } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import type { Endpoint, FieldError, Profile, SaveInput } from "../bindings/github.com/HumptyDumpty101/dbclutch/internal/profiles/models";
import { profilesSchema, saveResultSchema, testResultSchema, tlsSchema } from "./profiles.schemas";

function element<T extends HTMLElement>(id: string, kind: new () => T): T {
  const result = document.getElementById(id);
  if (!(result instanceof kind)) {
    throw new Error("The database editor could not be initialized.");
  }
  return result;
}

const heading = element("editor-heading", HTMLHeadingElement);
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

const controls = {
  name: element("name", HTMLInputElement),
  host: element("host", HTMLInputElement),
  port: element("port", HTMLInputElement),
  database: element("database", HTMLInputElement),
  username: element("username", HTMLInputElement),
  tlsMode: element("tlsMode", HTMLSelectElement),
  password: element("password", HTMLInputElement),
};

const controlsById: ReadonlyMap<string, HTMLElement> = new Map(Object.entries(controls));
const defaultEndpoint = {
  host: "",
  port: 5432,
  database: "",
  username: "",
  tlsMode: TLSMode.TLSVerifyFull,
} satisfies Endpoint;

const connectionMessages = {
  [ConnectionStatus.$zero]: "Could not test the connection. Try again.",
  [ConnectionStatus.ConnectionOK]: "Connected to PostgreSQL",
  [ConnectionStatus.ConnectionInvalid]: "Check the connection fields and enter the password again.",
  [ConnectionStatus.ConnectionAuth]: "PostgreSQL rejected authentication. Check the username and password.",
  [ConnectionStatus.ConnectionTLS]: "TLS verification failed. Check the hostname and trusted certificate.",
  [ConnectionStatus.ConnectionDatabase]: "PostgreSQL could not find the requested database.",
  [ConnectionStatus.ConnectionVersion]: "This connection requires a PostgreSQL 17 server.",
  [ConnectionStatus.ConnectionTimeout]: "The connection timed out. Check the host and port.",
  [ConnectionStatus.ConnectionUnavailable]: "Could not connect to PostgreSQL. Check the server and connection settings.",
  [ConnectionStatus.ConnectionBusy]: "A connection test is running. Try again shortly.",
} satisfies Readonly<Record<ConnectionStatus, string>>;

let savedProfiles: readonly Profile[] = [];
let selected: Profile | undefined;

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
    databaseDetails.textContent = databaseDetails.title = `${database} · ${username}`;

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

function openProfile(profile?: Profile): void {
  selected = profile;
  const endpoint = profile?.details.endpoint ?? defaultEndpoint;
  heading.textContent = profile?.details.name ?? "Add database";
  controls.name.value = profile?.details.name ?? "";
  controls.host.value = endpoint.host;
  controls.port.value = String(endpoint.port);
  controls.database.value = endpoint.database;
  controls.username.value = endpoint.username;
  controls.tlsMode.value = endpoint.tlsMode;
  controls.password.value = "";
  clearFeedback();
  reloadButton.hidden = true;
  renderProfiles();
}

function readEndpoint(): Endpoint {
  return {
    host: controls.host.value,
    port: Number.isInteger(controls.port.valueAsNumber) ? controls.port.valueAsNumber : 0,
    database: controls.database.value,
    username: controls.username.value,
    tlsMode: tlsSchema.parse(controls.tlsMode.value),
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
    const input: SaveInput = {
      id: selected?.id ?? "",
      revision: selected?.revision ?? 0,
      details: {
        endpoint: readEndpoint(),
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
    const pending = TestConnection(readEndpoint(), controls.password.value);
    controls.password.value = "";
    const result = testResultSchema.parse(await pending);
    setBusy(false);
    if (result.status === ConnectionStatus.ConnectionOK) {
      setNotice(`${connectionMessages[result.status]} ${result.serverVersion ?? "17"}.`, "success");
      testButton.focus();
    } else {
      setNotice(connectionMessages[result.status], "error");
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
  }
});
controls.password.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.isComposing) {
    event.preventDefault();
    void testConnection();
  }
});
void loadProfiles();
