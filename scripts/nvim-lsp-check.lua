-- Connects a real client (Neovim) to `infracle lsp` and checks that diagnostics, go to
-- definition, completion, rename and the verdicts of `infracle.verify` come back (docs/lsp.md,
-- 確かめ方).
--
-- usage, from the repository root after `cargo build --release`:
--   nvim --headless -u NONE -l scripts/nvim-lsp-check.lua
-- Set INFRACLE to use another binary. Exits 0 when every check passes, 1 otherwise.

local root = vim.fn.getcwd()
local bin = vim.env.INFRACLE or (root .. "/target/release/infracle")
local failed = false

local function check(ok, what)
  print((ok and "ok   " or "FAIL ") .. what)
  if not ok then
    failed = true
  end
end

local function attach(path, dir)
  vim.cmd.edit(vim.fn.fnameescape(path))
  local buf = vim.api.nvim_get_current_buf()
  vim.bo[buf].filetype = "infra"
  local id = vim.lsp.start(
    { name = "infracle", cmd = { bin, "lsp" }, root_dir = dir },
    { bufnr = buf }
  )
  vim.wait(10000, function()
    local c = vim.lsp.get_client_by_id(id)
    return c ~= nil and c.initialized
  end)
  return buf, vim.lsp.get_client_by_id(id)
end

-- 1. diagnostics while typing: a file with a name that is not declared, then the fix.
local dir = vim.fn.tempname()
vim.fn.mkdir(dir, "p")
local broken = dir .. "/a.infra"
vim.fn.writefile({
  'const A: Zone = { label: "a" }',
  'const B: Component = { label: "b", in: Missing, type: "vm", estimate: 99.9 }',
}, broken)
local buf, client = attach(broken, dir)
check(client ~= nil, "the client starts and initializes (" .. tostring(client and client.offset_encoding) .. ")")
vim.wait(10000, function()
  return #vim.diagnostic.get(buf) > 0
end)
local diags = vim.diagnostic.get(buf)
local unknown
for _, d in ipairs(diags) do
  if d.code == "UnknownReference" then
    unknown = d
  end
end
check(unknown ~= nil, "UnknownReference is shown as a diagnostic")
check(unknown ~= nil and unknown.severity == vim.diagnostic.severity.ERROR, "it is an error")
check(unknown ~= nil and unknown.lnum == 1 and unknown.message:find("Missing") ~= nil, "it is on line 2 and names `Missing`")
-- Typing the fix into the buffer (no save) clears it.
vim.api.nvim_buf_set_lines(buf, 1, 2, false, {
  'const B: Component = { label: "b", in: A, type: "vm", estimate: 99.9 }',
})
vim.wait(10000, function()
  for _, d in ipairs(vim.diagnostic.get(buf)) do
    if d.code == "UnknownReference" then
      return false
    end
  end
  return true
end)
local still = false
for _, d in ipairs(vim.diagnostic.get(buf)) do
  still = still or d.code == "UnknownReference"
end
check(not still, "the diagnostic is cleared after the edit, with the file unsaved")

-- 1b. completion in text that does not parse yet, from the last text that did.
local function complete_at(b, row, col)
  local r = vim.lsp.buf_request_sync(b, "textDocument/completion", {
    textDocument = { uri = vim.uri_from_bufnr(b) },
    position = { line = row, character = col },
  }, 10000)
  local res = r and r[client.id] and r[client.id].result
  local items = res and (res.items or res) or {}
  local names = {}
  for _, item in ipairs(items) do
    names[item.label] = item
  end
  return names
end
local function tail_complete(line)
  vim.api.nvim_buf_set_lines(buf, 2, -1, false, { line })
  vim.wait(300)
  return complete_at(buf, 2, #line)
end
local types = tail_complete("const C: ")
check(types["Zone"] ~= nil and types["Component"] ~= nil, "completion after `const C: ` offers the types")
local fields = tail_complete('const D: Role = { label: "d", ')
check(fields["needs"] ~= nil and fields["label"] == nil, "completion in a body offers the fields not yet written")
local relation = tail_complete('const E: Component = { label: "e", in: ')
check(relation["A"] ~= nil and relation["B"] == nil, "completion after `in: ` offers the domains only")
check(next(tail_complete('const F: Component = { label: "f" ')) == nil, "completion after a value offers nothing")
vim.api.nvim_buf_set_lines(buf, 2, -1, false, {})

-- 1c. rename a declaration from its name, and refuse a built-in kind.
local function rename_request(b, c, method, row, col, new)
  local params = {
    textDocument = { uri = vim.uri_from_bufnr(b) },
    position = { line = row, character = col },
    newName = new,
  }
  local r = vim.lsp.buf_request_sync(b, method, params, 10000)
  return r and r[c.id]
end
vim.wait(300)
local builtin = rename_request(buf, client, "textDocument/prepareRename", 0, 11)
check(builtin ~= nil and builtin.err ~= nil, "prepareRename on the built-in kind `Zone` is refused")
local prepared = rename_request(buf, client, "textDocument/prepareRename", 0, 6)
check(prepared ~= nil and prepared.err == nil and prepared.result ~= nil, "prepareRename on `A` answers")
local renamed = rename_request(buf, client, "textDocument/rename", 0, 6, "Zone1")
check(renamed ~= nil and renamed.err == nil and renamed.result ~= nil, "rename of `A` answers with edits")
if renamed and renamed.result then
  vim.lsp.util.apply_workspace_edit(renamed.result, client.offset_encoding)
end
local after = vim.api.nvim_buf_get_lines(buf, 0, -1, false)
check(after[1] == 'const Zone1: Zone = { label: "a" }' and after[2]:find("in: Zone1,", 1, true) ~= nil,
  "the declaration and its use were renamed in the buffer")
local clash = rename_request(buf, client, "textDocument/rename", 0, 6, "B")
check(clash ~= nil and clash.err ~= nil, "renaming onto an existing name is refused")

-- 2. go to definition from a model into a library.
local model = root .. "/samples/library/shop.infra"
local mbuf, mclient = attach(model, root .. "/samples/library")
vim.wait(10000, function()
  return vim.lsp.buf_is_attached(mbuf, mclient.id)
end)
local lines = vim.api.nvim_buf_get_lines(mbuf, 0, -1, false)
local row, col
for i, line in ipairs(lines) do
  local s = line:find("const App1: WebVm", 1, true)
  if s then
    row, col = i - 1, (line:find("WebVm", s, true)) - 1
  end
end
check(row ~= nil, "found `WebVm` in samples/library/shop.infra")
local result = vim.lsp.buf_request_sync(mbuf, "textDocument/definition", {
  textDocument = { uri = vim.uri_from_bufnr(mbuf) },
  position = { line = row, character = col },
}, 10000)
local location = result and result[mclient.id] and result[mclient.id].result
local uri = location and (location.uri or (location[1] and location[1].uri))
check(uri ~= nil and uri:find("samples/library/lib/web.infra", 1, true) ~= nil,
  "definition of `WebVm` is in samples/library/lib/web.infra (" .. tostring(uri) .. ")")

-- 3. model variants: definition from `override const` into the base, a base diagnostic shown
-- on the `extends` string, and a rename from the base that reaches a variant that is open and
-- one that is not.
-- The folder as the real path: a symlinked temporary directory would give the workspace
-- folder and the buffers two spellings of one path.
local vdir = vim.fn.tempname()
vim.fn.mkdir(vdir, "p")
vdir = vim.uv.fs_realpath(vdir)
vim.fn.writefile({
  "module t.base",
  'const Az1: Zone = { label: "az1" }',
  'const Az2: Zone = { label: "az2" }',
  'const Tier: Role = { label: "tier", needs: 1 }',
  'const Backup: Role = { label: "backup", needs: 1 }',
  'const App1: Component = { label: "a1", type: "vm", sla: 99.5, in: Az1, fulfils: Tier }',
  'const App2: Component = { label: "a2", type: "vm", sla: 99.5, in: Az2, fulfils: Backup }',
}, vdir .. "/base.infra")
vim.fn.writefile({
  "module t.open",
  'extends "./base.infra"',
  'override const App1: Component = { label: "a1b", type: "vm", sla: 99.9, in: Az1, fulfils: Tier }',
  "delete Backup",
}, vdir .. "/open.infra")
vim.fn.writefile({
  "module t.closed",
  'extends "./base.infra"',
  'override const Backup: Role = { label: "backup", needs: 2 }',
}, vdir .. "/closed.infra")
local vbuf, vclient = attach(vdir .. "/open.infra", vdir)
vim.wait(10000, function()
  for _, d in ipairs(vim.diagnostic.get(vbuf)) do
    if d.code == "OrphanComponent" then
      return true
    end
  end
  return false
end)
local forwarded
for _, d in ipairs(vim.diagnostic.get(vbuf)) do
  if d.code == "OrphanComponent" then
    forwarded = d
  end
end
check(
  forwarded ~= nil
    and forwarded.lnum == 1
    and forwarded.severity == vim.diagnostic.severity.WARN
    and forwarded.message:find("^in .*base.infra:7:7: component `App2` fulfils no role") ~= nil,
  "the base's new warning is shown on the variant's `extends` string"
)
local def = vim.lsp.buf_request_sync(vbuf, "textDocument/definition", {
  textDocument = { uri = vim.uri_from_bufnr(vbuf) },
  position = { line = 2, character = 15 },
}, 10000)
local loc = def and def[vclient.id] and def[vclient.id].result
local duri = loc and (loc.uri or (loc[1] and loc[1].uri))
local drange = loc and (loc.range or (loc[1] and loc[1].range))
check(
  duri ~= nil and duri:find("/base.infra", 1, true) ~= nil and drange ~= nil and drange.start.line == 5,
  "definition of `override const App1` is the declaration in the base"
)
local bbuf = attach(vdir .. "/base.infra", vdir)
vim.wait(10000, function()
  return vim.lsp.buf_is_attached(bbuf, vclient.id)
end)
vim.wait(300)
local from_base = rename_request(bbuf, vclient, "textDocument/rename", 4, 8, "Spare")
local changes = from_base and from_base.result and from_base.result.changes or {}
local function changed(name)
  for target, _ in pairs(changes) do
    if target:find("/" .. name, 1, true) then
      return true
    end
  end
  return false
end
check(
  from_base ~= nil
    and from_base.err == nil
    and changed("base.infra")
    and changed("open.infra")
    and changed("closed.infra"),
  "rename of `Backup` from the base reaches the open variant and the one that is not open"
)
local from_delete = rename_request(vbuf, vclient, "textDocument/rename", 3, 8, "Spare")
check(
  from_delete ~= nil and from_base ~= nil and vim.deep_equal(from_delete.result, from_base.result),
  "rename from `delete Backup` is the same edit"
)

-- 4. `infracle.verify`: an unmet verdict on the line that asks for it, gone after an edit.
local cdir = vim.fn.tempname()
vim.fn.mkdir(cdir, "p")
vim.fn.writefile(vim.fn.readfile(root .. "/samples/checkout/checkout.infra"), cdir .. "/checkout.infra")
local cbuf, cclient = attach(cdir .. "/checkout.infra", cdir)
local function verdicts(b)
  local out = {}
  for _, d in ipairs(vim.diagnostic.get(b)) do
    if d.source == "infracle verify" then
      table.insert(out, d)
    end
  end
  return out
end
local ran = vim.lsp.buf_request_sync(cbuf, "workspace/executeCommand", {
  command = "infracle.verify",
  arguments = { vim.uri_from_bufnr(cbuf) },
}, 30000)
local counts = ran and ran[cclient.id] and ran[cclient.id].result
check(counts ~= nil and counts.unmet == 4 and counts.met == 2 and counts.notDecided == 1, "infracle.verify answers the counts of the verdicts")
vim.wait(10000, function()
  return #verdicts(cbuf) > 0
end)
local slo
for _, d in ipairs(verdicts(cbuf)) do
  if d.message:find("^slo ") then
    slo = d
  end
end
check(
  slo ~= nil and slo.lnum == 40 and slo.severity == vim.diagnostic.severity.WARN and slo.message:find(": unmet") ~= nil,
  "the unmet slo is a warning on the line of `const Checkout: Service`"
)
vim.api.nvim_buf_set_lines(cbuf, -1, -1, false, { "// edited" })
vim.wait(10000, function()
  return #verdicts(cbuf) == 0
end)
check(#verdicts(cbuf) == 0, "an edit takes the verdicts away")

if failed then
  vim.cmd("cquit 1")
end
vim.cmd("qa!")
