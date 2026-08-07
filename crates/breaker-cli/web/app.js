const identityElement = document.querySelector("#identity");
const requestsElement = document.querySelector("#requests");
const updatedElement = document.querySelector("#updated");
const errorElement = document.querySelector("#error");

document.querySelector("#refresh").addEventListener("click", () => refresh());

async function refresh() {
  errorElement.textContent = "";
  try {
    const response = await fetch("/api/state", { cache: "no-store" });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error ?? "Could not load inbox");
    identityElement.textContent = body.identity;
    renderRequests(body.requests);
    updatedElement.textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (error) {
    errorElement.textContent = error.message;
  }
}

function renderRequests(requests) {
  if (requests.length === 0) {
    requestsElement.innerHTML = '<p class="muted">No requests in the relay.</p>';
    return;
  }
  requestsElement.replaceChildren(...requests.map(renderRequest));
}

function renderRequest(request) {
  const card = document.createElement("article");
  card.className = "request";
  const payload = request.payload;
  const expires = new Date(payload.expires_at * 1000).toLocaleString();
  card.innerHTML = `
    <div class="request-top">
      <div>
        <p class="label">${escapeHtml(request.status)}</p>
        <h3>Grant round ${payload.grant_index + 1}</h3>
      </div>
      <span class="turns">up to ${payload.max_turns} turns</span>
    </div>
    <dl>
      <div><dt>Requester</dt><dd><code>${escapeHtml(payload.requester)}</code></dd></div>
      <div><dt>Expires</dt><dd>${escapeHtml(expires)}</dd></div>
      <div><dt>Policy</dt><dd><code>${escapeHtml(payload.policy_id)}</code></dd></div>
    </dl>
  `;
  if (request.status === "pending") {
    const controls = document.createElement("div");
    controls.className = "controls";
    const turns = document.createElement("input");
    turns.type = "number";
    turns.min = "1";
    turns.max = String(payload.max_turns);
    turns.value = String(Math.min(payload.max_turns, 5));
    turns.setAttribute("aria-label", "Turns to grant");
    const grant = button("Grant", "primary", () => act(`/api/requests/${request.id}/grant`, { turns: Number(turns.value) }));
    const deny = button("Deny", "danger", () => act(`/api/requests/${request.id}/deny`, null));
    controls.append(turns, grant, deny);
    card.append(controls);
  } else if (request.grantToken) {
    const status = document.createElement("p");
    status.className = "success";
    status.textContent = "Grant is available for sync.";
    card.append(status);
  }
  return card;
}

async function act(path, body) {
  errorElement.textContent = "";
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : "{}",
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error ?? "Action failed");
    await refresh();
  } catch (error) {
    errorElement.textContent = error.message;
  }
}

function button(label, className, onClick) {
  const element = document.createElement("button");
  element.className = className;
  element.textContent = label;
  element.addEventListener("click", onClick);
  return element;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "'": "&#39;",
    '"': "&quot;",
  })[character]);
}

refresh();
