// Everything here is built with createElement + textContent rather than
// innerHTML. Request data reaches this page from a relay that is not trusted,
// and an injected script would run in this origin — where the session token
// lives. Interpolating any of it into markup would hand a hostile relay the
// ability to sign grants as the partner.

const SESSION = document.querySelector('meta[name="breaker-session"]').content;

const identityElement = document.querySelector("#identity");
const requestsElement = document.querySelector("#requests");
const updatedElement = document.querySelector("#updated");
const errorElement = document.querySelector("#error");

document.querySelector("#refresh").addEventListener("click", () => refresh());

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    cache: "no-store",
    headers: { ...(options.headers ?? {}), "X-Breaker-Session": SESSION },
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error ?? "Request failed");
  return body;
}

async function refresh() {
  errorElement.textContent = "";
  try {
    const body = await api("/api/state");
    identityElement.textContent = body.identity;
    renderRequests(body.requests);
    updatedElement.textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (error) {
    errorElement.textContent = error.message;
  }
}

function renderRequests(requests) {
  if (requests.length === 0) {
    const empty = element("p", "muted", "No requests in the relay.");
    requestsElement.replaceChildren(empty);
    return;
  }
  requestsElement.replaceChildren(...requests.map(renderRequest));
}

function renderRequest(request) {
  const card = element("article", "request");

  const top = element("div", "request-top");
  const heading = element("div");
  heading.append(
    element("p", "label", statusLabel(request)),
    element("h3", null, `Grant round ${request.grantRound}`),
  );
  top.append(heading, element("span", "turns", `up to ${request.maxTurns} turns`));
  card.append(top);

  const reason = element(
    "blockquote",
    request.reason ? "reason" : "reason muted",
    request.reason || "No reason given.",
  );
  // The reason is attacker-influenced free text, so let the browser decide its
  // base direction rather than letting the string dictate the surrounding layout.
  reason.setAttribute("dir", "auto");
  card.append(reason);

  card.append(
    definitions([
      ["Requester", request.requesterLabel, true],
      ["Expires", new Date(request.expiresAt * 1000).toLocaleString(), false],
      ["Policy", request.policyId, true],
    ]),
  );

  if (request.actionable) {
    card.append(controls(request));
  } else if (request.grantedTurns !== null && request.grantedTurns !== undefined) {
    card.append(element("p", "success", `Granted ${request.grantedTurns} turns.`));
  }

  // The relay's own label is shown only when it disagrees with what we verified.
  if (request.relayStatus !== request.state) {
    card.append(
      element("p", "muted small", `The relay reports this as "${request.relayStatus}".`),
    );
  }
  return card;
}

function statusLabel(request) {
  return request.state;
}

function definitions(rows) {
  const list = element("dl");
  for (const [term, value, monospace] of rows) {
    const row = element("div");
    const definition = element("dd");
    definition.append(monospace ? element("code", null, value) : document.createTextNode(value));
    row.append(element("dt", null, term), definition);
    list.append(row);
  }
  return list;
}

function controls(request) {
  const wrapper = element("div", "controls");
  const turns = document.createElement("input");
  turns.type = "number";
  turns.min = "1";
  // Clamped to the verified maximum, not to anything the relay claimed.
  turns.max = String(request.maxTurns);
  turns.value = String(Math.min(request.maxTurns, 5));
  turns.setAttribute("aria-label", "Turns to grant");

  const grant = button("Grant", "primary", () =>
    act(`/api/requests/${encodeURIComponent(request.id)}/grant`, {
      turns: Number(turns.value),
    }),
  );
  const deny = button("Deny", "danger", () =>
    act(`/api/requests/${encodeURIComponent(request.id)}/deny`, null),
  );
  wrapper.append(turns, grant, deny);
  return wrapper;
}

async function act(path, body) {
  errorElement.textContent = "";
  try {
    await api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : "{}",
    });
    await refresh();
  } catch (error) {
    errorElement.textContent = error.message;
  }
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, className, onClick) {
  const node = element("button", className, label);
  node.addEventListener("click", onClick);
  return node;
}

refresh();
