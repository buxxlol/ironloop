"use strict";
// Everything the server sends is untrusted: file and share names can be hostile. Text only ever
// reaches the page through h(), which makes text nodes. Never use innerHTML here.

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";
const LANES = ["red", "pentest", "blue"]; // attack, test, defend: left to right on the mat
const ROLES = {
  red: "plans the next attack", pentest: "tests every way in", blue: "fixes, with your OK",
};
const LEVELS = { 1: "Low", 2: "Medium", 3: "High", 4: "Critical" };
const KINDS = { windows: "Windows PC", linux: "Linux server", bot: "Discord bot" };
const STATUSES = {
  closed: "Closed", undone: "Undone", failed: "The change did not go through",
  "did not work": "Did not work, so it was undone",
  started: "Interrupted. The change may have been made",
};
const calm = matchMedia("(prefers-reduced-motion: reduce)");

let token = "", data = null, deskId = sessionStorage.getItem("desk") || "";
let failures = 0, timer = 0, polling = false, again = false;
let job = null; // what this page asked for, until the server has finished it
let result = null; // how that ended
let confirming = "", focusNext = "", speaker = "", playing = false, visit = 0;
let feed = { desk: "", last: "", team: "" };
const open = new Set(), broken = {};

// --- Building the page -----------------------------------------------------------------------------

/** A hostile file name can use invisible characters to reverse or hide the text around it. Show them. */
const clean = (text) => String(text).replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
  (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else if (value === true) el.setAttribute(name, "");
    else if (value !== false && value != null) el.setAttribute(name, value);
  }
  el.append(...children.flat().filter((c) => c != null && c !== false && c !== "")
    .map((c) => (c instanceof Node ? c : clean(c))));
  return el;
}

function svg(tag, props, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(props)) el.setAttribute(name, value);
  el.append(...children);
  return el;
}

/** Triangle, circle, square: each agent is known by its shape and lane, not only its colour. */
function mark(team) {
  const shape = {
    red: ["path", { d: "M10 2.5 18.5 17.5h-17z" }], pentest: ["circle", { cx: 10, cy: 10, r: 7 }],
    blue: ["path", { d: "M3 3h14v14H3z" }],
  }[team];
  return svg("svg", { viewBox: "0 0 20 20", class: `mark ${team}`, "aria-hidden": "true" },
    svg(...shape));
}

/** Redraws a section only when its data changed, and gives keyboard focus back afterwards. */
function draw(el, value, build) {
  const now = JSON.stringify(value);
  if (el.drawn === now) return;
  const key = el.contains(document.activeElement) && document.activeElement.dataset.key;
  el.drawn = now;
  el.replaceChildren(...build().filter(Boolean));
  if (key) find(key)?.focus({ preventScroll: true });
}

const find = (key) => [...document.querySelectorAll("[data-key]")].find((e) => e.dataset.key === key);
const names = () => data.agents;
const desk = () => data.desks.find((d) => d.id === deskId) || data.desks[0];
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const sentence = (text) => capital(text.trim()) + (/[.!?]$/.test(text.trim()) ? "" : ".");
const count = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const machine = (d) => (d.practice && KINDS[d.kind] ? `Practice ${KINDS[d.kind]}` : capital(d.label));
const busy = (d) => Boolean(d.busy || playing || (job && job.desk === d.id));

function ago(seconds) {
  const gone = Math.max(0, Date.now() / 1000 - seconds);
  if (gone < 60) return "just now";
  if (gone < 3600) return `${Math.floor(gone / 60)} min ago`;
  if (gone < 86400) return `${count(Math.floor(gone / 3600), "hour")} ago`;
  return new Date(seconds * 1000).toLocaleDateString(undefined, { day: "numeric", month: "long" });
}
const when = (seconds) => h("time", {
  "data-time": seconds, datetime: new Date(seconds * 1000).toISOString(),
}, ago(seconds));

// --- Sections --------------------------------------------------------------------------------------

function drawTop(d) {
  const desks = data.desks.map((x) => [x.id, machine(x), x.findings.length, x.scanned_at > 0]);
  draw($("top"), [data.product, desks, d.id, d.watching, busy(d)], () => [
    h("p", { class: "name" }, h("img", { src: "/icon.svg", alt: "", width: 28, height: 28 }), data.product),
    h("div", { class: "controls" },
      h("label", { class: "watch" },
        h("input", {
          type: "checkbox", role: "switch", "data-key": "watch", checked: d.watching,
          "aria-describedby": "watch-help", onchange: (e) => watch(d, e.target.checked),
        }),
        h("span", { class: "slider", "aria-hidden": "true" }), "Watch"),
      h("span", { id: "watch-help", class: "sr" }, `Checks again every ${data.watch_every / 60} minutes while the program is running.`),
      h("button", {
        type: "button", class: "button", "data-key": "scan", "aria-disabled": String(busy(d)),
        onclick: () => start("scan", d),
      }, busy(d) ? "Working…" : "Scan again")),
    data.desks.length > 1 && h("nav", { class: "machines", "aria-label": "Machines" },
      desks.map(([id, name, found, scanned]) => h("button", {
        type: "button", "data-key": `desk:${id}`, "aria-current": id === d.id ? "true" : false,
        onclick: () => choose(id),
      }, h("span", null, name, " "), h("small", null, scanned ? count(found, "weakness", "weaknesses") : "Not scanned yet")))),
  ]);
}

/** The weakness to start with: on the best route, breaks the most routes, and preferably fixable here. */
function fixFirst(d) {
  const uses = (id) => d.routes.filter((r) => r.steps.some((s) => s.finding === id)).length;
  const onBest = (d.routes[0]?.steps || []).map((s) => d.findings.find((f) => f.id === s.finding)).filter(Boolean);
  onBest.sort((a, b) => b.fixable - a.fixable || uses(b.id) - uses(a.id) || b.severity - a.severity);
  return onBest[0] || d.findings[0];
}

function drawSummary(d) {
  const [best] = d.routes, first = fixFirst(d), red = names().red;
  const shownElsewhere = result && result.desk === d.id && result.text === sentence(d.error);
  const words = ["no steps", "one step", "two steps", "three steps", "four steps"];
  let headline;
  if (!d.scanned_at) headline = d.busy ? `${names().pentest} is testing every way in.` : "This machine has not been checked yet.";
  else if (best) headline = `${red} is ${words[best.steps.length] || count(best.steps.length, "step")} from ${best.goal_label}.`;
  else headline = `None of ${red}’s routes work right now.`;
  const levels = [4, 3, 2, 1].map((n) => [n, d.findings.filter((f) => f.severity === n).length]).filter(([, n]) => n);

  draw($("summary"), [d.id, headline, levels, first?.id, d.unchecked, d.scanned_at, d.error, shownElsewhere], () => [
    h("p", { class: "machine" }, machine(d), d.scanned_at ? [", checked ", when(d.scanned_at)] : ""),
    h("h1", { id: "headline" }, headline),
    d.error && !shownElsewhere && h("p", { class: "note bad" }, h("strong", null, "The last job stopped. "), sentence(d.error)),
    d.scanned_at > 0 && h("p", { class: "tally" },
      d.findings.length ? `${count(d.findings.length, "weakness", "weaknesses")} found: ` : "None of the checks found a weakness.",
      levels.map(([level, n], i) => [i ? ", " : "", h("span", { class: level === 4 ? "critical" : "" }, `${n} ${LEVELS[level].toLowerCase()}`)]).flat(),
      levels.length ? "." : ""),
    d.scanned_at > 0 && h("div", { class: "next" },
      first && h("div", null,
        h("h2", null, "Fix this first"),
        h("p", null, h("button", { type: "button", class: "link", "data-key": "first", onclick: () => show(first.id) }, first.title)),
        h("p", { class: "quiet" }, !best ? "It is the most serious weakness left." : first.fixable ? `${names().blue} can fix it here, and it breaks the best route.` : "It has to be done by hand, and it breaks the best route.")),
      h("div", null,
        h("h2", null, "Not checked"),
        d.unchecked.length
          ? h("ul", { class: "unchecked" }, d.unchecked.map((x) => h("li", null, x)))
          : h("p", null, "Every check for this kind of machine ran."),
        h("p", { class: "quiet" }, d.unchecked.length ? "These could not be read, so they may still be a problem." : "They cover the common ways in, not every one."))),
  ]);
}

function route(d, r, extra = {}) {
  const gone = extra.gone || [];
  let cut = false;
  const steps = r.steps.map((s) => {
    const closed = gone.includes(s.finding), after = cut;
    cut = cut || closed;
    const known = d.findings.some((f) => f.id === s.finding);
    return h("li", { class: `step${closed ? " cut" : after ? " after" : ""}` },
      h("span", { class: "line", "aria-hidden": "true" }, closed && mark("blue")),
      known && !closed
        ? h("button", { type: "button", class: "link", "data-key": `step:${r.id}:${s.finding}`, onclick: () => show(s.finding) }, s.text)
        : h("span", null, s.text),
      closed && h("small", null, "Closed"),
      !s.finding && h("small", null, "Always possible"));
  });
  return h("ol", { class: `route${extra.best ? " best" : ""}${extra.fresh ? " fresh" : ""}` },
    h("li", { class: "end" }, h("span", { class: "dot", "aria-hidden": "true" }), "Outside"),
    steps,
    h("li", { class: `end goal${cut ? " after" : ""}` }, h("span", { class: "dot", "aria-hidden": "true" }), capital(r.goal_label)));
}

function drawRoutes(d) {
  const lost = broken[d.id], [best, ...rest] = d.routes, a = d.advice;
  const pick = a && d.routes.find((r) => r.id === a.route);
  const picks = a ? a.fix_first.map((id) => d.findings.find((f) => f.id === id)).filter(Boolean) : [];
  const badge = (r) => pick === r && h("p", { class: "pick" }, "The AI’s pick");
  draw($("routes"), [d.id, d.routes, lost, a, d.thinking, d.has_ai, d.scanned_at > 0, d.findings.map((f) => f.id)], () => [
    h("h2", { id: "routes-title" }, `${names().red}’s routes`),
    lost && h("div", { class: "lost" },
      h("h3", null, lost.routes.length === 1 ? "This route no longer works" : `These ${lost.routes.length} routes no longer work`),
      lost.routes.map((r) => route(d, r, { gone: lost.gone, fresh: Date.now() - lost.at < 1500 }))),
    best && h("div", { class: "predicted" },
      h("h3", null, mark("red"), "Predicted next move"), badge(best), route(d, best, { best: true })),
    d.thinking && h("p", { class: "opinion thinking" }, "The AI on this computer is thinking about these routes…"),
    a && (a.why || a.summary) && h("div", { class: "opinion" },
      h("h3", null, "The AI’s opinion"),
      a.why && h("p", null, a.why), a.summary && h("p", null, a.summary),
      picks.length > 0 && h("p", null, "It would fix, in order: "),
      picks.length > 0 && h("ol", { class: "picks" }, picks.map((f) =>
        h("li", null, h("button", { type: "button", class: "link", "data-key": `pick:${f.id}`, onclick: () => show(f.id) }, f.title)))),
      h("p", { class: "quiet" }, `Written by ${a.model}. It can be wrong, and it cannot change anything.`)),
    rest.length > 0 && h("div", { class: "others" }, h("h3", null, "Other strong routes"),
      rest.map((r) => h("div", null, badge(r), route(d, r)))),
    h("p", { class: "quiet" }, !d.scanned_at ? "Routes appear here after the first scan."
      : best ? "The top few, strongest first. The order is not the chance of being hacked."
        : "Nothing found so far joins up into a way in. That covers only what was checked."),
  ]);
}

function severity(n) {
  return h("span", { class: `severity s${n}` },
    h("span", { class: "bars", "aria-hidden": "true" }, [1, 2, 3, 4].map((i) => h("i", { class: i <= n ? "on" : "" }))),
    LEVELS[n] || "", h("span", { class: "sr" }, ": "));
}

function weaknessBody(d, f) {
  const working = job && job.desk === d.id && job.target === f.id;
  const ended = result && result.desk === d.id && result.target === f.id && !result.ok;
  const { blue, pentest } = names();
  return [
    h("p", null, f.why),
    f.detail && h("dl", null, h("dt", null, "On this machine"), h("dd", null, f.detail)),
    ended && h("p", { class: "note bad", tabindex: "-1", "data-key": "result" }, result.text),
    working ? h("p", { class: "note", tabindex: "-1", "data-key": "progress" }, h("span", { id: "progress" }, `${blue} is starting the fix.`))
      : confirming === f.id ? h("div", { class: "confirm", role: "group", "aria-labelledby": "confirm-title" },
        h("h4", { id: "confirm-title", tabindex: "-1", "data-key": "confirm" }, `Let ${blue} fix this?`),
        f.warning && h("p", { class: "warning" }, h("strong", null, "Before you do: "), f.warning),
        h("p", null, `${pentest} will then try the same way in again. If it still works, the change is undone. You can also undo it later.`),
        h("div", { class: "actions" },
          h("button", { type: "button", class: "button", "data-key": "cancel", onclick: cancel }, "Cancel"),
          h("button", { type: "button", class: "button primary", "data-key": "yes", "aria-disabled": String(busy(d)), onclick: () => start("fix", d, f) }, "Fix it now")))
        : f.fixable ? h("div", { class: "actions" }, h("button", {
          type: "button", class: "button primary", "data-key": `fix:${f.id}`,
          onclick: () => { confirming = f.id; focusNext = "confirm"; render(); },
        }, "Fix this…"))
          : h("div", { class: "byhand" }, h("h4", null, "Do this by hand"), h("p", null, f.manual),
            h("p", { class: "quiet" }, "Then scan again to check that it worked.")),
  ];
}

function drawWeaknesses(d) {
  const first = fixFirst(d);
  const closed = result && result.desk === d.id && result.kind === "fix" && result.ok ? result : null;
  const uses = (id) => d.routes.filter((r) => r.steps.some((s) => s.finding === id)).length;
  const waiting = busy(d), lost = closed && broken[d.id];
  draw($("weaknesses"), [d.id, d.findings, d.routes.map((r) => r.id), confirming, closed, lost, job, result, waiting, d.scanned_at > 0], () => {
    const rows = d.findings.map((f, i) => {
      const isOpen = open.has(f.id), id = `w${i}`;
      return h("li", { class: "weakness", "data-open": String(isOpen) },
        h("h3", null, h("button", {
          type: "button", "aria-expanded": String(isOpen), "aria-controls": id, "data-key": `w:${f.id}`,
          onclick: (e) => toggle(e.currentTarget, f.id),
        }, severity(f.severity), h("span", { class: "title" }, f.title, h("span", { class: "sr" }, ". ")),
        h("span", { class: "how" }, f.id === first.id && h("b", null, "Fix first "), f.fixable ? "Fix here" : "By hand",
          uses(f.id) > 0 && `, on ${count(uses(f.id), "route")}`))),
        h("div", { class: "panel", id, inert: !isOpen }, h("div", null, h("div", { class: "body" }, weaknessBody(d, f)))));
    });
    if (closed) rows.splice(closed.index, 0, h("li", { class: "closed" },
      h("p", { tabindex: "-1", "data-key": "result" }, mark("blue"), h("span", null, h("strong", null, "Closed: "), h("s", null, closed.title), h("br"), closed.text)),
      lost && h("div", { class: "lost" }, h("p", null, lost.routes.length === 1 ? "That broke this route:" : `That broke these ${lost.routes.length} routes:`),
        lost.routes.map((r) => route(d, r, { gone: lost.gone, fresh: Date.now() - lost.at < 1500 }))),
      closed.entry && h("button", { type: "button", class: "button", "data-key": "undo-result", "aria-disabled": String(waiting), onclick: () => start("undo", d, closed.entry) }, "Undo")));
    return [
      h("h2", { id: "weaknesses-title" }, "Weaknesses"),
      rows.length ? h("ul", { class: "list" }, rows)
        : h("p", { class: "quiet" }, d.scanned_at ? "None of the checks found a weakness. See “Not checked” for what was missed." : "They appear here after the first scan."),
    ];
  });
}

function drawHistory(d) {
  const note = result && result.desk === d.id && result.kind === "undo" ? result : null;
  draw($("history"), [d.id, d.history, busy(d), note], () => [
    h("h2", { id: "history-title" }, "Past fixes"),
    note && h("p", { class: `note${note.ok ? "" : " bad"}`, tabindex: "-1", "data-key": "undo-note" }, note.text),
    d.history.length ? h("ul", { class: "list past" }, d.history.map((e) => h("li", null,
      h("div", null, h("strong", null, e.title), h("p", { class: "quiet" }, STATUSES[e.status] || e.status, ", ", when(e.time))),
      ["closed", "started"].includes(e.status) && h("button", {
        type: "button", class: "button", "data-key": `undo:${e.id}`, "aria-label": `Undo: ${e.title}`,
        "aria-disabled": String(busy(d)), onclick: () => start("undo", d, e),
      }, "Undo"))))
      : h("p", { class: "quiet" }, "Fixes made here are listed in this place, and each one can be undone."),
  ]);
}

// --- The mat ---------------------------------------------------------------------------------------

function doing(d) {
  if (speaker) return speaker;
  if (d.busy === "fix" || d.busy === "undo") return "blue";
  if (d.busy) return "pentest";
  return d.thinking ? "red" : "";
}

function drawCorners(d) {
  const active = doing(d);
  const state = (team) => (team !== active ? (team === "pentest" && d.watching ? "Watching" : "")
    : speaker ? "On the move" : { red: "Thinking", pentest: "Testing", blue: "Fixing" }[team]);
  draw($("corners"), [names(), active, d.watching, speaker], () => LANES.map((team, lane) =>
    h("li", { class: `corner lane${lane}${team === active ? " active" : ""}` }, mark(team),
      h("p", null, h("strong", null, names()[team] || team), " ", h("span", null, ROLES[team])),
      h("span", { class: "state" }, state(team)))));
}

const eventKey = (e) => `${e.time}|${e.team}|${e.text}`;

function addEvent(e, fresh) {
  const lane = Math.max(0, LANES.indexOf(e.team)), from = LANES.indexOf(feed.team);
  const same = feed.team === e.team, floor = $("floor");
  const x = (n) => 14 + 28 * n; // three lanes of 28, stretched to --lane in style.css
  const row = h("li", { class: `event lane${lane} ${e.team}${same ? " same" : ""}${fresh ? " fresh" : ""}` },
    !same && from >= 0 && svg("svg", { viewBox: "0 0 84 28", preserveAspectRatio: "none", class: "pass", "aria-hidden": "true" },
      svg("path", { d: `M${x(from)} 0C${x(from)} 18 ${x(lane)} 10 ${x(lane)} 28`, pathLength: 1 })),
    mark(LANES[lane]),
    h("p", null, h("strong", { class: same ? "sr" : "" }, `${names()[e.team] || e.team}: `), e.text));
  const atEnd = floor.scrollHeight - floor.scrollTop - floor.clientHeight < 60;
  $("feed").append(row);
  while ($("feed").children.length > 200) $("feed").firstChild.remove();
  if (atEnd || !fresh) floor.scrollTop = floor.scrollHeight; // leave people who scrolled back alone
  feed.team = e.team;
  feed.last = eventKey(e);
}

function resetFeed(d) {
  feed = { desk: d.id, last: "", team: "" };
  $("feed").replaceChildren();
  for (const e of d.events) addEvent(e, false);
  feed.pin = true; // to the newest event, once the page around it has its final size
}

/** Shows new events one at a time, because a whole exchange can finish between two polls. */
async function play(events) {
  const mine = visit, pause = Math.min(520, 3000 / events.length);
  playing = true;
  for (const e of events) {
    if (mine !== visit) break;
    speaker = e.team;
    render();
    addEvent(e, true);
    const progress = $("progress");
    // Rogue plans ahead, which would read here as if it were part of the fix.
    if (progress && e.team !== "red") progress.textContent = clean(`${names()[e.team] || e.team}: ${e.text}`);
    await new Promise((done) => setTimeout(done, pause));
  }
  speaker = "";
  playing = false;
}

// --- Talking to the server -------------------------------------------------------------------------

async function ask(path, body) {
  return fetch(path, {
    method: body ? "POST" : "GET", headers: { "X-Token": token, "Content-Type": "application/json" },
    body: body && JSON.stringify(body), cache: "no-store",
  });
}

async function poll() {
  clearTimeout(timer);
  if (polling) { again = true; return; }
  polling = true;
  again = false;
  try {
    const reply = await ask("/api/state");
    if (reply.status === 403) { locked(); return; }
    if (!reply.ok) throw new Error("bad reply");
    const next = await reply.json();
    failures = 0;
    alertText("");
    await receive(next);
  } catch (error) {
    if (!(error instanceof TypeError) && error.message !== "bad reply") console.error(error);
    if (++failures > 1 || !data) stopped();
  } finally {
    polling = false;
  }
  if (!token) return;
  const active = data?.desks.some((d) => d.busy || d.thinking) || job || failures;
  timer = setTimeout(poll, again ? 0 : document.hidden ? 15000 : active ? 600 : 3000);
}

async function receive(next) {
  const before = data;
  if (!data) data = next;
  if (!next.desks.some((d) => d.id === deskId)) deskId = next.desks[0]?.id;
  const d = next.desks.find((x) => x.id === deskId);
  $("screen").hidden = true;
  $("app").hidden = false;
  if (!d) return;

  if (feed.desk !== d.id) {
    data = next;
    resetFeed(d);
  } else {
    const seen = d.events.map(eventKey).lastIndexOf(feed.last);
    const fresh = d.events.slice(seen + 1);
    if (seen < 0 && feed.last) resetFeed(d); // too many missed to replay
    else if (fresh.length && (calm.matches || document.hidden)) fresh.forEach((e) => addEvent(e, false));
    else if (fresh.length) await play(fresh);
  }
  for (const now of next.desks) noteBroken(before?.desks.find((x) => x.id === now.id), now);
  data = next;
  settle();
  render();
}

/** Keeps the routes that a change just broke, so people can see what their fix did. */
function noteBroken(was, now) {
  if (!was || was === now) return;
  const ids = new Set(now.findings.map((f) => f.id)), old = new Set(was.findings.map((f) => f.id));
  const gone = [...old].filter((id) => !ids.has(id));
  if (!gone.length && old.size === ids.size) return;
  const routes = was.routes.filter((r) => r.steps.some((s) => gone.includes(s.finding)));
  if (routes.length) broken[now.id] = { gone, routes, at: Date.now() };
  else delete broken[now.id];
}

/** Turns a finished job into a plain result. */
function settle() {
  const d = job && data.desks.find((x) => x.id === job.desk);
  if (!d || d.busy) return;
  const done = job, entry = d.history.find((e) => !done.history.includes(e.id)), { pentest } = names();
  job = null;
  result = { desk: d.id, kind: done.kind, target: done.target, title: done.title, index: done.index, ok: !d.error, text: d.error && sentence(d.error) };
  if (done.kind === "scan") {
    if (!d.error) announce(`Scan finished. ${count(d.findings.length, "weakness", "weaknesses")} found.`);
    result = null;
    return;
  }
  const back = d.findings.find((f) => f.title === done.title);
  if (result.ok && done.kind === "undo") {
    result.text = back ? "Undone. That weakness is open again." : "Undone.";
    focusNext = back && done.from !== "history" ? `w:${back.id}` : "undo-note";
  } else if (result.ok) {
    result.ok = entry?.status === "closed" || !d.findings.some((f) => f.id === done.target);
    result.entry = entry;
    result.text = result.ok ? `${pentest} tried the same way in again and it no longer works.`
      : `${pentest} tried again and the way in still worked, so the change was undone.`;
    focusNext = "result";
  } else focusNext = done.kind === "undo" ? "undo-note" : "result";
  if (!result.ok) open.add(done.target);
  announce(result.ok && done.kind === "fix" ? `Closed: ${done.title}. ${result.text}` : result.text);
  // Focus follows the result only if it was left behind by the button that went away.
  const at = document.activeElement;
  if (at && at !== document.body && !["progress", "yes"].includes(at.dataset.key) && !at.dataset.key?.startsWith("undo")) focusNext = "";
}

async function start(kind, d, item) {
  if (busy(d)) return;
  const from = document.activeElement?.dataset.key?.startsWith("undo:") ? "history" : "list";
  result = null;
  confirming = "";
  delete broken[d.id];
  job = {
    kind, desk: d.id, target: item?.id || "", title: item?.title || "", from,
    index: d.findings.findIndex((f) => f.id === item?.id), history: d.history.map((e) => e.id),
  };
  if (kind === "fix") focusNext = "progress";
  render();
  try {
    const reply = await ask(`/api/${kind}`, { desk: d.id, target: job.target });
    if (reply.status === 403) { locked(); return; }
    if (!reply.ok) refuse(reply.status === 409 ? "Another job is already running on this machine. Try again when it has finished." : "The program did not accept that. Reload the page and try again.");
  } catch {
    refuse("That did not reach the program. It may have stopped.");
  }
  poll();
}

function refuse(text) {
  result = { ...job, ok: false, text };
  open.add(job.target);
  if (job.kind === "scan") { result = null; alertText(text); }
  job = null;
  announce(text);
  render();
}

async function watch(d, on) {
  try {
    const reply = await ask("/api/watch", { desk: d.id, on });
    if (reply.ok) announce(on ? "Watch is on." : "Watch is off.");
  } catch { /* the next poll shows the real state and says the program has stopped */ }
  $("top").drawn = ""; // put the switch back to whatever the server says
  poll();
}

// --- What people do --------------------------------------------------------------------------------

function choose(id) {
  deskId = id;
  sessionStorage.setItem("desk", id);
  visit++;
  confirming = "";
  resetFeed(desk());
  render();
}

function toggle(button, id) {
  const on = !open.has(id), row = button.closest("li");
  if (on) open.add(id); else open.delete(id);
  row.dataset.open = on;
  button.setAttribute("aria-expanded", on);
  row.querySelector(".panel").inert = !on;
}

function show(id) {
  const button = find(`w:${id}`);
  if (!button) return;
  if (!open.has(id)) toggle(button, id);
  button.focus({ preventScroll: true });
  button.scrollIntoView({ block: "start", behavior: calm.matches ? "auto" : "smooth" });
}

function cancel() {
  focusNext = `fix:${confirming}`;
  confirming = "";
  render();
}

function render() {
  const d = data && desk();
  if (!d) return;
  document.title = `${d.practice ? "Practice: " : ""}${data.product}`;
  $("practice").hidden = !d.practice;
  drawTop(d);
  drawSummary(d);
  drawCorners(d);
  drawRoutes(d);
  drawWeaknesses(d);
  drawHistory(d);
  for (const el of document.querySelectorAll("[data-time]")) el.textContent = ago(Number(el.dataset.time));
  if (feed.pin) $("floor").scrollTop = $("floor").scrollHeight;
  feed.pin = false;
  if (focusNext) {
    find(focusNext)?.focus({ preventScroll: false });
    focusNext = "";
  }
}

const announce = (text) => { $("status").textContent = clean(text); };
function alertText(text) {
  if ($("alert").textContent !== text) $("alert").textContent = text;
}

function fullPage(title, ...lines) {
  $("app").hidden = true;
  $("screen").hidden = false;
  $("screen").replaceChildren(h("h1", null, title), ...lines.map((x) => h("p", null, x)));
}

function locked() {
  clearTimeout(timer);
  token = "";
  data = null;
  sessionStorage.removeItem("token");
  alertText("");
  fullPage("Open the link from your terminal",
    "This page only works with the full link that the program printed when it started, including the part after the #.",
    "If you restarted the program, the old link has stopped working. Use the new one.");
}

function stopped() {
  if (data) {
    alertText("The program has stopped, so this page is out of date. Start it again, then open the new link it prints.");
  } else {
    fullPage("The program is not answering", "Start it again in your terminal, then open the new link it prints. This page keeps trying in the meantime.");
  }
}

function begin() {
  const given = location.hash.slice(1);
  if (given) {
    sessionStorage.setItem("token", given);
    history.replaceState(null, "", location.pathname); // keep the token out of screenshots and history
    data = null;
    feed.desk = "";
  }
  token = sessionStorage.getItem("token") || "";
  if (token) poll(); else locked();
}

document.addEventListener("visibilitychange", () => { if (!document.hidden && token) poll(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && confirming) cancel(); });
addEventListener("hashchange", begin);
begin();
