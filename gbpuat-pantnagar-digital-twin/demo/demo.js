// The demo page: starts the pretend server, then shows the app three times, as a student, as a tuk-tuk driver and as the team that runs it.
import { startServer } from "./server.js";

const PEOPLE = {
  student: { title: "Student", hint: "Ananya, 2nd year. Try Market, Groups, or ask for a tuk-tuk.", page: "../app/#home", at: { latitude: 29.0222, longitude: 79.4885 } },
  driver: { title: "Tuk-tuk driver", hint: "Ramesh. Go on duty, then ask for a ride as the student.", page: "../tuktuk/#driver", at: { latitude: 29.0241, longitude: 79.4902 } },
  team: { title: "Team", hint: "Dashboard: check student IDs, drivers and posts.", page: "../app/#dashboard", at: { latitude: 29.0222, longitude: 79.4885 } },
};
// Opened with an ID (../app/demo.js): that person first, one at a time, and a way out.
const as = new URLSearchParams(location.search).get("as"), first = PEOPLE[as] ? as : "student";
if (PEOPLE[as]) {
  document.body.classList.add("one");
  document.querySelector("header p").textContent = "All names are made up.";
  const out = document.querySelector("header a"); out.textContent = "Leave the demo"; out.href = "#"; out.onclick = (e) => { e.preventDefault(); window.top.location.reload(); };
}
const wait = document.querySelector("#wait"), nav = document.querySelector("nav"), main = document.querySelector("main");

const show = (role) => {
  for (const b of nav.children) b.setAttribute("aria-pressed", String(b.dataset.show === role));
  for (const f of main.children) f.hidden = f.dataset.role !== role;
};

const begin = async () => {
  const server = await startServer((text) => { wait.firstElementChild.textContent = text; });
  const boxes = {};
  // What campus/app/demo.js inside the three frames uses.
  window.CampusDemo = {
    answer: server.answer,
    place: (role) => PEOPLE[role].at,
    kept: (name) => {
      if (!boxes[name]) {
        boxes[name] = {};
        if (PEOPLE[name]) {
          boxes[name]["pantnagar-app:v1:session"] = JSON.stringify({ access: "demo", refresh: "demo", until: Date.now() + 864e5, uid: server.idOf(name), email: `${name}@example.com` });
          boxes[name]["pantnagar-app:v1:cloud"] = "true";
        }
      }
      return boxes[name];
    },
  };
  for (const [role, { title, hint, page }] of Object.entries(PEOPLE)) {
    const figure = document.createElement("figure"), caption = document.createElement("figcaption"), name = document.createElement("b"), frame = document.createElement("iframe");
    name.textContent = title; caption.append(name, document.createElement("br"), hint);
    frame.name = `campus-demo:${role}`; frame.title = `The app as ${title.toLowerCase()}`; frame.allow = "geolocation"; frame.src = page;
    figure.dataset.role = role; figure.append(caption, frame); main.append(figure);
  }
  for (const b of nav.children) b.onclick = () => show(b.dataset.show);
  wait.hidden = true; nav.hidden = main.hidden = false; show(first);
};

begin().catch((e) => {
  console.error(e);
  wait.innerHTML = "<p>The demo could not start on this browser. Please try the newest Chrome, Edge, Safari or Firefox.</p>";
});
