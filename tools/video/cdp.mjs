// Minimal Chrome DevTools Protocol helper: evaluate JavaScript in the voice/render window.
export async function connect(port, urlPrefix) {
  const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = list.find((t) => t.type === "page" && t.url.startsWith(urlPrefix));
  if (!page) throw new Error(`no page starting with ${urlPrefix} on port ${port}`);
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));
  let id = 0;
  const evaluate = (expression) => new Promise((resolve, reject) => {
    const my = ++id;
    const on = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id !== my) return;
      ws.removeEventListener("message", on);
      if (m.result?.exceptionDetails) reject(new Error(JSON.stringify(m.result.exceptionDetails.exception?.value ?? m.result.exceptionDetails.text)));
      else resolve(m.result?.result?.value);
    };
    ws.addEventListener("message", on);
    ws.send(JSON.stringify({ id: my, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true, userGesture: true } }));
  });
  return { evaluate, close: () => ws.close() };
}
