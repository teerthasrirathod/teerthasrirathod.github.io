// A pretend Supabase inside the visitor's browser: Postgres itself (PGlite) with the app's own migrations, so that the demo follows the same rules
// as the app. It answers the questions that campus/app/demo.js hands over, and never asks another computer for anything but the demo's own files.

const NAMES = ["student", "driver", "team", "kabir", "ritika", "arjun", "sneha", "dev", "farah", "nikhil", "tara", "imran", "prof", "alum", "driver2"];
const idOf = (name) => `00000000-0000-4000-8000-${String(NAMES.indexOf(name) + 1).padStart(12, "0")}`;
const plainName = (s) => { if (!/^[a-z_]+$/.test(s)) throw new Error("not a name: " + s); return `"${s}"`; };

export async function startServer(say) {
  say("Loading the database…");
  const [{ PGlite }, base, seed] = await Promise.all([import("./pglite/index.js"), fetch("base.sql").then((r) => r.text()), fetch("seed.sql").then((r) => r.text())]);
  const db = await PGlite.create();
  say("Setting up the campus…");
  await db.exec(base);
  for (const name of NAMES) {
    await db.query(`insert into auth.users (id, email, email_confirmed_at, raw_app_meta_data) values ($1, $2, now(), '{"provider": "email"}')`, [idOf(name), `${name}@example.com`]);
  }
  say("Bringing in the people…");
  await db.exec(seed);

  // One question after the other, each as the person who asks.
  let queue = Promise.resolve();
  const inTurn = (work) => { const run = queue.then(work); queue = run.catch(() => {}); return run; };
  const as = (uid, sql, values) => inTurn(async () => {
    await db.query("select set_config('request.jwt.claims', $1, false)", [JSON.stringify({ sub: uid, role: "authenticated" })]);
    await db.exec("set role authenticated");
    try { return await db.query(sql, values); } finally { await db.exec("reset role"); }
  });

  const json = (value, status = 200) => ({ status, body: value === undefined ? null : JSON.stringify(value) });
  const refused = (e) => json({ code: e.code, message: e.message }, e.code === "42501" ? 403 : 400);

  // --- Functions of the database ---
  const shapes = new Map();
  const shapeOf = async (name) => {
    if (!shapes.has(name)) {
      shapes.set(name, (await inTurn(() => db.query(`select p.proretset as rows, format_type(p.prorettype, null) as gives,
        coalesce((select json_object_agg(p.proargnames[i], format_type(p.proargtypes[i - 1], null)) from generate_series(1, p.pronargs) i), '{}') as takes
        from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' and p.proname = $1`, [name]))).rows);
    }
    return shapes.get(name);
  };
  const callFunction = async (uid, name, args) => {
    const keys = Object.keys(args), shape = (await shapeOf(name)).find((s) => keys.every((k) => k in s.takes));
    if (!shape) return json({ code: "PGRST202", message: "no such function" }, 404);
    const list = keys.map((k, i) => `"${k}" => $${i + 1}::${shape.takes[k]}`).join(", ");
    const values = keys.map((k) => (/^jsonb?$/.test(shape.takes[k]) && args[k] !== null ? JSON.stringify(args[k]) : args[k]));
    const { rows } = await as(uid, `select ${shape.rows ? "* from " : ""}public.${plainName(name)}(${list})`, values);
    return json(shape.rows ? rows : shape.gives === "void" ? null : Object.values(rows[0])[0]);
  };

  // --- Tables: only the few ways of asking that the app uses ---
  const filters = (query, table, values) => {
    const where = [];
    for (const [key, value] of query) {
      if (["select", "order", "limit", "offset"].includes(key)) continue;
      if (key === "and") {
        for (const [, word] of value.matchAll(/title\.ilike\.\*(.*?)\*/g)) { values.push(`%${word}%`); where.push(`(t.title ilike $${values.length} or t.note ilike $${values.length} or t.by_name ilike $${values.length})`); }
        continue;
      }
      const dot = value.indexOf("."), how = value.slice(0, dot), what = value.slice(dot + 1), column = "t." + plainName(key);
      if (how === "is") { where.push(`${column} is ${{ true: "true", false: "false", null: "null" }[what]}`); continue; }
      const sign = { eq: "=", neq: "<>", gte: ">=", lte: "<=" }[how];
      if (!sign) throw new Error("the demo does not know " + how);
      values.push(what); where.push(how === "gte" || how === "lte" ? `${column} ${sign} $${values.length}::timestamptz` : `${column}::text ${sign} $${values.length}`);
    }
    return where.length ? " where " + where.join(" and ") : "";
  };
  const table = async (uid, method, name, query, body) => {
    const t = "public." + plainName(name), values = [];
    if (method === "GET") {
      const wanted = query.get("select") || "*", columns = wanted === "*" ? "t.*" : wanted.split(",").map((c) => "t." + plainName(c)).join(", ");
      const order = (query.get("order") || "").split(",").filter(Boolean).map((o) => { const [c, way] = o.split("."); return `t.${plainName(c)} ${way === "desc" ? "desc" : "asc"}`; }).join(", ");
      const sql = `select ${columns} from ${t} t${filters(query, name, values)}${order ? " order by " + order : ""} limit ${Number(query.get("limit")) || 1000} offset ${Number(query.get("offset")) || 0}`;
      return json((await as(uid, sql, values)).rows);
    }
    if (method === "DELETE") { await as(uid, `delete from ${t} t${filters(query, name, values)}`, values); return json(undefined, 204); }
    values.push(JSON.stringify(body));
    const columns = Object.keys(body).map(plainName), from = `jsonb_populate_record(null::${t}, $1::jsonb) r`;
    if (method === "POST") {
      await as(uid, `insert into ${t} (${columns.join(", ")}) select ${columns.map((c) => "r." + c).join(", ")} from ${from}`, values);
      // What was saved is read back the way the app reads it, because the person may not see every column.
      if (!["offers", "surveys"].includes(name)) return json(undefined, 201);
      return json((await as(uid, `select t.* from ${t} t where t.${name === "offers" ? "owner" : "by"} = $1 order by t.created_at desc limit 1`, [uid])).rows, 201);
    }
    return json((await as(uid, `update ${t} t set ${columns.map((c) => `${c} = r.${c}`).join(", ")} from ${from}${filters(query, name, values)} returning t.*`, values)).rows);
  };

  // --- Files: kept in memory, seen by whom the rules allow ---
  const files = new Map();
  const storage = async (uid, method, path, body) => {
    const [first, ...rest] = path.split("/");
    if (first === "list") return json((await as(uid, "select name from storage.objects where bucket_id = $1 and name like $2", [rest[0], body.prefix + "/%"])).rows.map((r) => ({ name: r.name.split("/").pop() })));
    if (first === "authenticated") {
      const box = rest[0], name = rest.slice(1).join("/"), found = (await as(uid, "select 1 from storage.objects where bucket_id = $1 and name = $2", [box, name])).rows.length, file = files.get(`${box}/${name}`);
      return found && file ? { status: 200, body: file, type: file.type } : json({ message: "not found" }, 400);
    }
    const name = rest.join("/");
    if (method === "DELETE") {
      for (const n of (body && body.prefixes) || [name]) { await as(uid, "delete from storage.objects where bucket_id = $1 and name = $2", [first, n]); files.delete(`${first}/${n}`); }
      return json([]);
    }
    await as(uid, "insert into storage.objects (bucket_id, name) values ($1, $2)", [first, name]); files.set(`${first}/${name}`, body);
    return json({ Key: name });
  };

  const login = (role) => ({ access_token: "demo", refresh_token: "demo", expires_in: 86400, user: { id: idOf(role), email: `${role}@example.com` } });
  return {
    idOf,
    async answer(role, { method, path, query, body }) {
      const uid = idOf(role), file = body && typeof body === "object", data = file ? body : body ? JSON.parse(body) : {}, [, service, , ...rest] = path.split("/"), q = new URLSearchParams(query);
      try {
        if (service === "auth") return json(rest[0] === "settings" ? { external: { google: false, email: true }, mailer_autoconfirm: true } : rest[0] === "logout" ? undefined : login(role));
        if (service === "storage") return await storage(uid, method, decodeURIComponent(rest.slice(1).join("/")), data);
        if (service !== "rest") return json({ message: "not part of the demo" }, 404);
        return rest[0] === "rpc" ? await callFunction(uid, rest[1], data) : await table(uid, method, rest[0], q, data);
      } catch (e) { return refused(e); }
    },
  };
}
