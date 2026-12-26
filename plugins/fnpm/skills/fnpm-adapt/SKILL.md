---
name: fnpm-adapt
description: Use when the user wants to isolate, wrap or decouple a third-party JavaScript/TypeScript package behind the project's own interface - an anti-corruption layer, a port and adapter, a facade over axios/lodash/date-fns/an SDK, or preparing to swap a library. Generates the layer with fnpm from real usage, then reviews and reshapes it toward the project's domain.
---

# Anti-corruption layers with fnpm

`fnpm adapt` reads how the project's source files use a package (AST, nothing
is installed or sent anywhere) and writes, under `adapter_dir`
(`src/adapters` by default):

- TypeScript (`tsconfig.json` present): `<pkg>.port.ts` (an interface with only
  the members the code uses), `<pkg>.adapter.ts` (implementation backed by the
  package), `index.ts`.
- JavaScript: `<pkg>.adapter.js` (the adapter object is the boundary) and
  `index.js`.

The generated code mirrors the package API one-to-one. That is a starting
point, not the goal: **you are the reviewer** that turns it into an interface
shaped by the project's domain. Do not use `--ai` (the optional Ollama
review): your own review replaces it.

## 1. Generate

MCP tool `adapt_package` with `package` and `cwd` = the project's absolute
path. Without MCP: `fnpm adapt <pkg> --json --yes` (one JSON document on
stdout).

Read the result (`structuredContent`, or stdout):

- `usage`: `default_called`, `default_members`, `named_members`
- `generated`: `port` (null in JavaScript), `adapter`, `index`; null when no
  usage was found
- `importing_files`: the files that import the package directly
- `next_steps`: what to do next

Refusals:

- **No usage** (`generated: null`): the package is not imported in the
  project's source files. Tell the user; nothing was written.
- **`ok: false` with "already exists"**: a layer, or a barrel from
  `fnpm add --adapter`, is already at that path, and nothing was written. Do
  not delete those files to regenerate without asking: they may hold the
  user's edits. Review and reshape the existing files instead.
- **`No configuration found`**: run `fnpm setup <pm> --no-hooks` first (see
  the `fnpm` skill for picking `<pm>`).

## 2. Review

Read the port and adapter, and a few of the `importing_files` to see what the
code does with the package (fetching invoices? formatting dates for a
report?). Then give at most 8 short, concrete suggestions:

- **Domain names** for the port and its members, from how they are used:
  `HttpClient.get` → `InvoiceGateway.fetchInvoice`, `AxiosPort` →
  `PaymentsApi`.
- **Cohesion**: members to merge, split or hide. Two calls always made
  together become one method; a member nothing uses goes away.
- **The project's own types** instead of the package's: no `AxiosResponse`,
  `AxiosRequestConfig` or `Dayjs` in the port's signatures; return the
  project's `Invoice`, take a `Money`, throw the project's errors.

## 3. Reshape and migrate

Show the user the proposed port (names and signatures) before editing. Once
they agree:

1. Rewrite the port with the domain names and types; keep the package import
   only in the adapter.
2. Update the adapter so each port member maps to the package calls,
   converting the package's types to the project's.
3. Export the new names from `index`.
4. Point the `importing_files` at the adapter directory instead of the
   package. If that touches many files, say how many and ask first.
5. Run the project's type check and tests.

The TypeScript port imports the package's types, so it type-checks only once
the package is installed. Install it through fnpm (`add_package` or
`fnpm add <pkg> --json --yes`), never with the package manager directly.
