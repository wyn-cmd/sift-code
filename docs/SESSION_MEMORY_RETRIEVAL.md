---
owner: "@wyn-cmd"
backup: "@esengine"
status: active
reviewed: 2026-09-29
---

# Context Engine v2: Instructions, Memory, & Retrieval

Context Engine v2 gives Reasonix two durable context layers with different
authority:

- **Standing instructions** define how the agent must work.
- **Background memory** stores facts that may help later but can become stale.

Keeping those layers separate is the central design rule. A fact should not
silently become a command, & a long-lived rule should not depend on retrieval
finding it at the right moment.

## Choose the right layer

| Put this in | Use it for | Examples |
| --- | --- | --- |
| `AGENTS.md`, `REASONIX.md`, or `CLAUDE.md` | Rules that must be present on every relevant turn | required test commands, repository boundaries, review conventions |
| Project memory | Durable facts that apply only to this workspace | release branch, non-obvious service constraint, project ticket URL |
| Global memory | A fact that should be available in every workspace | a user preference explicitly chosen as global |
| Session history | Original wording, tool output, or a decision that is not yet a stable fact | an error from yesterday, an abandoned approach |

Keep instruction files short. They are part of the cache-stable prompt prefix,
so every extra paragraph is carried by every turn. Store discoverable facts as
memory instead.

A minimal project file is usually enough:

```markdown
# Build and verify

- Run `go test ./...` before reporting completion.
- Do not edit generated files under `internal/ext/extension/protocol/`.
- Keep public API changes backward compatible.
```

In the CLI, `/remember <note>` & `# <note>` directly append a note to the
project instruction document. They are shortcuts for standing guidance, not the
agent's background-fact `remember` tool.

## Instruction resolution

Reasonix recognizes `REASONIX.md`, `AGENTS.md`, & `CLAUDE.md`, plus matching `.local.md` variants. It first loads user-global instruction files from the Reasonix home directory.

It then walks from the workspace root to the target path; at each directory it loads the normal files followed by that directory's `.local.md` files.

Deeper directories beat broader directories, & a local variant beats normal files in the same directory. Later entries therefore win when rules conflict. The current user request remains the highest-authority user instruction.

Files with identical expanded content are deduplicated, preferring the more specific source.

An instruction file can import another file with a standalone relative line:

```markdown
@docs/agent-testing.md
```

Imports are expanded deterministically, deduplicated, limited to five levels,
& confined to the directory owned by the source instruction file. Absolute
paths, parent escapes, symlink escapes, unreadable imports, & cycles are
rejected & surfaced as diagnostics rather than silently trusted.

Use the following command to see the actual result:

```text
/memory instructions
```

It reports load precedence, scope, target directory, imports, & diagnostics.
The desktop Context Center exposes the same provenance.

## Background fact model

Each fact is a Markdown file with:

- an immutable `id`;
- a monotonic `revision`;
- `created_at` & `updated_at` timestamps;
- a human-readable name, title, & description;
- an independent `type` & `scope`;
- optional search `keywords`: aliases & translations of key terms that let
  a paraphrased or cross-language query reach the fact;
- an optional `subject_key`: a dotted key naming the question the fact
  answers (`project.package_manager`, `user.response_style`);
- the Markdown body.

`type` classifies the content:

- `user`: user identity or preferences;
- `feedback`: guidance about how to work & why;
- `project`: project goals or constraints not already evident in the repository;
- `reference`: external resources such as URLs or ticket IDs.

`scope` controls reach:

- `project` is the safe default;
- `global` must be chosen explicitly.

Type does not imply scope. Project feedback remains project-local, & a global
reference remains a reference.

A subject key is the knowledge-conflict model: one scope holds at most one active value per subject. Saving a second fact for a held subject is rejected with the holder's id, so "npm → pnpm" becomes a revision of one fact instead of two contradicting facts both staying active.

`/memory subjects` lists the keys in use; facts answering the same subject count as equivalent for overrides & recall suppression regardless of their names & titles.

When equivalent project & global facts exist, automatic recall uses the
project fact. Both remain visible in Context Center & `/memory`, with the
override explained instead of deleting or hiding either source.

A third dimension, `activation`, is orthogonal to both: `relevant` (the default) keeps a fact retrieval-only, while `pinned` snapshots its body into a lower-priority stable-guidance section at session start.

Pinning is an explicit user choice (`/memory pin <id-or-name>`, or asking the assistant), & total pinned bodies are capped at 1,500 characters (enforced when pinning, with overflow directed to REASONIX.md/AGENTS.md instructions, where always-binding rules belong).

A fact is either pinned (in the prefix) or relevant (recallable): never both, never neither.

For compatibility, legacy globally scoped `user` & `feedback` facts that
predate the field stay pinned until explicitly unpinned. When an equivalent
project fact exists, it suppresses pinned global guidance before the stable
prefix is built, so project-over-global precedence does not depend on a later
recall match.

## Automatic recall

Before each real user turn, Reasonix searches active facts using the raw user
message. Host-added provider context is not fed back into the query. The selected
facts are appended to that user turn as a bounded, low-authority suffix; they do
not mutate the system prompt or tool schema.

The search runs over the snapshot the session loaded; this session's own
memory writes refresh it. Edits made outside the session are handled as follows:

- Before each recall, the facts the previous turn handed the model (its recall
  hits, plus any fact an update note carried) are re-read from their own files,
  one file each, & compared by content.
- A recall that returns no hits keeps the previous set: those facts are still the
  ones the model holds, so they are still the ones re-checked.
- Content that no longer matches, or a file that is gone, reloads the snapshot,
  so the model reads the edit. Size & modification time decide nothing: a
  rewrite can preserve both.
- A fact whose own file no longer parses to the very body the turn delivered,
  the file changed between the snapshot load & its first recall, is checked by
  its identity instead of its bytes, so the next turn still sees the edit. A fact
  whose file is not where its name says is checked the same way.
- A fact edited into relevance without ever having been a hit stays invisible
  until the session reloads: recall does no full scan.

Recall is conservative:

- generic turns such as "continue" do not trigger recall;
- distinctive lexical matches are ranked with BM25 (CJK text is matched by
  character bigrams, so a hit needs a real word overlap, not scattered common
  characters);
- project facts receive a small relevance preference;
- stale facts are down-ranked, not silently deleted;
- equivalent project facts suppress global fallbacks for that recall;
- global `user` / `feedback` facts already present as stable guidance are not
  duplicated by automatic recall;
- at most four facts & 2,400 characters are included by default;
- fact storage paths are omitted, & home-directory prefixes in snippets are
  replaced with `<local-home>`.

Freshness defaults depend on fact type:

| Type | Fresh | Current | Stale after |
| --- | ---: | ---: | ---: |
| `reference` | 14 days | 45 days | 45 days |
| `project` | 30 days | 180 days | 180 days |
| `user`, `feedback` | 90 days | 365 days | 365 days |

Type is a default, not a truth about volatility: a README location can hold for years while a release branch dies in days. An explicit `volatility` overrides the type windows: `volatile` (7 / 30 days), `stable` (90 / 365 days), or `evergreen` (never ages).

Two optional timestamps refine it further:

- `expires_at` is a hard boundary: past it the fact is `expired` & excluded from automatic recall entirely (explicit search still finds it).
- `last_verified_at`, stamped by `/memory verify <id-or-name>` or by the assistant re-confirming a fact, renews the freshness clock without changing what `updated_at` means.

Freshness is a warning & ranking signal, not a truth claim. Recalled text
explicitly tells the model that it may be wrong & cannot override the current
request or standing instructions.

Inspect the last decision with:

```text
/memory recall
```

The trace includes the query, selected IDs & revisions, scores, match reasons,
freshness, budget use, omitted count, & suppression reason.

The explicit read-only `memory` tool remains available for deeper `search`,
`read`, & `list` operations. Use `history` instead when exact wording or tool
output matters.

## Safe writes & confirmation

The ordinary path is zero-configuration. Reasonix may automatically create a
new memory only when all of these conditions hold:

- the owning controller has the current project store (interactive or top-level
  headless, never a sub-agent);
- the type is explicitly `project` or `reference`;
- the scope is project or omitted;
- the operation is create-only, not an update;
- the body is within the automatic-write budget;
- no credential, secret, private key, or email address is detected;
- no fact with the same name, title, or description already exists.

The grant is one-shot & the storage layer enforces create-only semantics, so a
concurrent fact cannot be overwritten after assessment.

Everything else still requires explicit confirmation:

- global facts;
- `user` preferences & `feedback`;
- updates to an existing ID or revision;
- possible duplicates;
- sensitive or oversized content;
- every `forget` operation.

Auto & Yolo do not bypass those confirmations. Guardian & permission hooks cannot approve them for the user. A top-level headless controller may use only the same one-shot low-risk create path above.

Sub-agents & headless surfaces without the owning scoped controller fail closed; all other memory mutations still require an interactive confirmation surface.

Direct edits made by the user in Context Center, `/remember`, restore, &
recovery commands are already explicit user actions & do not add another
approval prompt.

## Revisions, archive, & recovery

Updating a fact creates an immutable snapshot of the previous revision. A stale
`expected_revision` is rejected instead of overwriting a newer edit.

Restoring an old revision does not rewind storage in place. Reasonix copies the
chosen content into a new, higher revision, preserving a monotonic audit trail:

```text
/memory revisions <id-or-name>
/memory restore <id-or-name> <revision>
```

`forget` removes a fact from active recall & moves it to `.archive/`. Recovery
accepts only an archive entry owned by the current store, rejects symlink &
path escapes, refuses ID/name collisions, & never overwrites an active file:

```text
/memory archived
/memory recover <archive-path>
```

Recovered content also becomes a new monotonic revision. Restore & recovery
apply to the current session through a one-turn tail note, then join the stable
prefix naturally on the next session.

A missing memory directory is treated as empty. Permission denial & other
directory I/O errors are reported instead of returning partial lists or
calculating a revision from incomplete history.

The same rule holds for one fact file: a file that exists but cannot be read is
reported as unreadable rather than absent. Listings name it beside the facts that
loaded, recall still serves the readable facts & its audit names it, & a save
by that name is refused instead of rewriting bytes nobody read.

Recovery stops before creating
a snapshot or an active fact when history cannot be read. Session loading keeps
the read failure, omits incomplete pinned guidance, & reports recall as
unavailable on relevant turns.

These conditions require a permission change,
sandbox denial, or storage fault; they do not establish data deletion.

缺失的记忆目录按空目录处理；权限拒绝和其他目录 I/O 错误会明确报错，
不会返回不完整的列表，也不会根据不完整的历史计算版本号。

单条记忆文件同样如此：文件存在但读不出来时会报为「无法读取」，而不是
当作不存在。列表会把它和读出的记忆并列显示，召回仍使用可读的记忆并在
审计中列出它，按名字保存会被拒绝，不会覆盖没人读过的字节。

历史读取失败时，
归档恢复会在创建快照或活动记忆前停止。会话加载保留读取错误，省略不完整的
固定记忆，并在相关回合说明召回不可用。触发条件是权限变化、沙箱拒绝或存储
故障；这些现象本身不能证明数据已被删除。

## Zero-configuration suggestions

Opening the desktop Suggestions tab automatically scans recent local user turns.
There is no setup toggle. It proposes:

- durable memory candidates from explicit preferences, constraints, & project
  conventions;
- Skill candidates from repeated workflow patterns.

Scanning uses original user content, deduplicates against facts from both scopes & loaded instruction bodies, & never writes by itself. Every candidate shows evidence & must be explicitly accepted.

Remote workspaces fail closed: Reasonix does not fall back to local sessions or local memory when the remote surface cannot provide the feature.

## Management surfaces

Bare `/memory` shows every active fact from both scopes, including ID, revision,
type, scope, freshness, & storage provenance. Structured completion is
available in CLI, desktop, & remote workspaces.

| Command | Result |
| --- | --- |
| `/memory` | Combined instruction, fact, & archive summary |
| `/memory instructions` | Precedence, directories, imports, diagnostics |
| `/memory recall` | Last automatic-recall trace |
| `/memory revisions <ref>` | Active fact & immutable history |
| `/memory restore <ref> <revision>` | Restore as a new revision |
| `/memory archived` | Archived facts & paths |
| `/memory recover <path>` | Recover an owned archive as a new revision |

Context Center provides the same model visually, including conflicts &
project-over-global explanations.

## Upgrade compatibility

Context Engine v2 upgrades existing stores without requiring setup:

- legacy facts without IDs receive deterministic `legacy-*` identities;
- missing revisions start at revision 1;
- missing scope is inferred from the containing project/global directory;
- migration is idempotent & writes the new metadata only once;
- compatibility routing fields keep older clients from moving facts to the
  wrong directory when versions share a state root;
- old `MEMORY.md` indexes are treated as derived data & rebuilt from fact
  files;
- legacy Memory v5 `<memory-compiler-execution>` transcript blocks remain
  readable, while the retired `[agent].memory_compiler` setting is removed.

No vector database, embedding service, setup wizard, or re-index command is
required.

### Legacy migration backups

Before rewriting a legacy fact, migration saves its exact original bytes under
`<memory-store>/.migration-backup/<original-filename>`. `manifest.json` records
the first backup time (UTC) & app version.

Backups are never overwritten or automatically pruned. They are retained
indefinitely & are excluded from active memory listings, recall, the prompt
prefix, & configuration backup exports.

The migrated fact still starts at revision 1; these copies are outside revision
history & cannot be selected by `/memory restore`.

To recover manually:

1. Close sessions using the store. Copy the current fact & its migration backup
   to a separate recovery directory before editing either.
2. Open the backup copy to recover unknown metadata, original formatting, or
   content. Merge needed content into the active fact, retaining its current ID
   & revision, or use the normal memory update flow for an audited revision.
3. For an exact original-file recovery, copy the backup over the active file while
   the app is closed. The next boot migrates it again; the first backup remains.
   Keep the separate recovery copy if exact legacy bytes must remain available.

If preservation fails, boot warns with `memory.migration_backup` & leaves that
fact untouched. Correct the storage problem & restart to retry migration.

## Cache & privacy contract

- Standing instructions & pinned memory bodies join the stable prefix at
  session start. The derived fact index does not: it is reached through the
  `memory` tool.
- Provider-visible instruction provenance uses stable `workspace/...` &
  `user/...` labels; absolute source & store paths stay in local diagnostics.
- Provider-visible memory tool results use stable `project/<name>.md` & `global/<name>.md` references.
- Those references round-trip directly through read, update, revision, & archive operations, including when both scopes contain the same name; Context Center & local recovery diagnostics retain the real storage paths.
- Dynamic recall & mid-session changes are appended only to the current user
  turn.
- Diagnostics never enter provider requests.
- Automatic recall omits fact storage paths & redacts home-directory prefixes
  in snippets.
- External approval notifications receive the tool name, not memory contents.
- Remote management uses the remote controller's memory catalog & never reads
  the desktop machine's local store as a fallback.

This keeps the provider-visible prefix stable while making dynamic context
observable & recoverable.
