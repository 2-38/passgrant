/* passgrant Approver PWA Service Worker — RFC 8291 Web Push + notification click routing */
"use strict";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let payload = {
    title: "Passgrant Approval Required",
    body: "Open to review and approve with your passkey.",
    approvalUrl: "/",
    verificationCode: "",
  };
  if (event.data) {
    try {
      const parsed = event.data.json();
      payload = {
        title: parsed.title || payload.title,
        body: parsed.verificationCode
          ? `[${parsed.verificationCode}] ${parsed.body || ""}`.trim()
          : parsed.body || payload.body,
        approvalUrl: parsed.approvalUrl || payload.approvalUrl,
        verificationCode: parsed.verificationCode || "",
      };
    } catch {
      payload.body = event.data.text();
    }
  }

  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      tag: payload.verificationCode || "passgrant-stepup",
      requireInteraction: true,
      data: { approvalUrl: payload.approvalUrl },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl =
    (event.notification.data && event.notification.data.approvalUrl) || "/";
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url.endsWith(targetUrl) && "focus" in client) {
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    }),
  );
});
