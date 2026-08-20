/// <reference lib="webworker" />

import { loadIdentity } from "./storage";

declare const __BREAKER_CACHE_NAME__: string;

const worker = globalThis as unknown as ServiceWorkerGlobalScope;

interface BrowserPushEvent extends ExtendableEvent {
  readonly data: { json(): unknown } | null;
}

interface BrowserNotificationEvent extends ExtendableEvent {
  readonly notification: Notification;
}

const CACHE_NAME = __BREAKER_CACHE_NAME__;
const SHELL = ["/", "/app.js", "/style.css", "/manifest.webmanifest", "/icon.svg"];

worker.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL)).then(() => worker.skipWaiting()));
});

worker.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => worker.clients.claim()),
  );
});

worker.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (url.origin !== worker.location.origin) return;
  if (url.pathname.startsWith("/api/")) {
    event.respondWith(fetch(request).catch(() => new Response('{"error":"offline"}', {
      status: 503,
      headers: { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" },
    })));
    return;
  }
  if (request.method !== "GET") return;
  if (request.mode === "navigate") {
    event.respondWith(caches.match("/").then((response) => response ?? fetch(request)));
    return;
  }
  event.respondWith(
    fetch(request)
      .then(async (response) => {
        if (response.ok) void (await caches.open(CACHE_NAME)).put(request, response.clone());
        return response;
      })
      .catch(async () => (await caches.match(request)) ?? Response.error()),
  );
});

worker.addEventListener("push", ((rawEvent: Event) => {
  const event = rawEvent as BrowserPushEvent;
  let requestId = "";
  try {
    const payload = event.data?.json() as { type?: unknown; data?: { requestId?: unknown } } | undefined;
    if (payload?.type === "breaker-request" && typeof payload.data?.requestId === "string") {
      requestId = payload.data.requestId;
    }
  } catch {
    // Every accepted push remains user-visible; malformed data is reduced to the
    // same generic notification instead of being rendered or silently ignored.
  }
  event.waitUntil((async () => {
    let locale: "en" | "zh-TW" = "en";
    try {
      locale = (await loadIdentity())?.locale ?? "en";
    } catch {
      // A missing or unavailable device store has no trusted locale. The same
      // privacy-minimal English notice remains visible instead of dropping push.
    }
    await worker.registration.showNotification("Breaker", {
      body: locale === "zh-TW" ? "有一筆 Breaker 請求正在等你決定。" : "A Breaker request is waiting for your decision.",
      icon: "/icon-192.png",
      badge: "/badge-96.png",
      tag: requestId ? `breaker-${requestId}` : "breaker-request",
      data: { requestId },
    });
  })());
}) as EventListener);

worker.addEventListener("notificationclick", ((rawEvent: Event) => {
  const event = rawEvent as BrowserNotificationEvent;
  event.notification.close();
  const requestId = typeof event.notification.data?.requestId === "string" ? event.notification.data.requestId : "";
  const target = requestId ? `/?request=${encodeURIComponent(requestId)}#inbox` : "/#inbox";
  event.waitUntil(
    worker.clients.matchAll({ type: "window", includeUncontrolled: true }).then(async (clients) => {
      for (const client of clients) {
        if (new URL(client.url).origin === worker.location.origin) {
          await client.navigate(target);
          return client.focus();
        }
      }
      return worker.clients.openWindow(target);
    }),
  );
}) as EventListener);
