-- Connects a real client (Neovim) to `infracle lsp` and checks that diagnostics and go to
-- definition come back (docs/lsp.md, 確かめ方).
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

vim.cmd("qa!")
os.exit(failed and 1 or 0)
