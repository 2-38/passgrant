/* passgrant.2-38.com Service Worker — Web Push notification receiver (strict CSP, zero external deps) */

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let data = {
    title: "Passgrant Step-Up Approval",
    body: "An AI agent requested Step-Up Passkey approval.",
    verificationCode: "",
    approvalUrl: "/",
  };
  if (event.data) {
    try {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        data = {
          title: typeof parsed.title === "string" ? parsed.title : data.title,
          body: typeof parsed.body === "string" ? parsed.body : data.body,
          verificationCode: typeof parsed.verificationCode === "string" ? parsed.verificationCode : "",
          approvalUrl: typeof parsed.approvalUrl === "string" ? parsed.approvalUrl : "/",
        };
      }
    } catch {
      const text = event.data.text();
      if (text) data.body = text;
    }
  }

  const targetUrl =
    data.approvalUrl.startsWith("/") || data.approvalUrl.startsWith(self.location.origin)
      ? data.approvalUrl
      : "/";

  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      icon: "/icon.svg",
      badge: "/icon.svg",
      tag: data.verificationCode ? `passgrant-${data.verificationCode}` : "passgrant-stepup",
      requireInteraction: true,
      data: { url: targetUrl },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || "/";
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ("focus" in client && client.url === targetUrl) {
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
