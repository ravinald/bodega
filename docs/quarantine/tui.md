# Quarantining from the TUI

The same three scenarios as [Quarantining from the shell](cli.md), driven from bodega's interactive TUI.
[Quarantining a compromised release](README.md) sets up the situation and the flags they use.

## Why use the TUI for this

The TUI is for triage.
It shows the full tree on the left, the selected package's details on the right, and the audit log at the bottom, all at once.
When you're trying to answer "what state is this package actually in right now, on this mirror" without losing your place, a live tree beats a shell history.

Everything in the CLI walkthrough works here; this is just the keyboard-driven equivalent.

## Launching

```bash
bodega shell
```

Three panes come up: **Sources** (tree, top-left), **Details** (right), **Log** (bottom-left).
Everything that follows happens in Sources unless noted.

Useful keys you'll need throughout:

| Key                | Action                                                                  |
| ------------------ | ----------------------------------------------------------------------- |
| `↑`/`↓` or `j`/`k` | Move cursor                                                             |
| `→`/`l` or `Enter` | Expand node                                                             |
| `←`/`h`            | Collapse node                                                           |
| `/`                | Filter the tree                                                         |
| `E`                | Edit the selected entry (opens raw-JSON editor)                         |
| `H`                | Toggle hidden on every version of the selected package                  |
| `F`                | Toggle frozen on every version of the selected package                  |
| `i`                | Host inventory: the hosts bodega knows; `Enter` opens one host's report |
| `Q`                | Refusal queue: approve or dismiss refused client requests               |
| `Ctrl+S`           | Save (inside the JSON editor)                                           |
| `Esc`              | Discard / dismiss                                                       |
| `?`                | Help overlay                                                            |
| `q`                | Quit                                                                    |

## Starting state

Navigate: expand `npm/`, expand `@example-corp/widget-cli`.
You should see a single version leaf labelled `latest`:

```text
v N npm/
  v @example-corp/widget-cli
     - latest
```

Cursor on the `latest` leaf shows the version entry in the Details pane.
The JSON blob on the right shows the full manifest.

![The Sources tree with npm/ and @example-corp/widget-cli expanded and the latest leaf selected, beside the Details pane showing that version and the package's full manifest](../images/tui-main-view.png)

## Scenario 1: quarantine 1.5.0, pin to 1.4.2

1. Cursor on the `@example-corp/widget-cli` package header (not on the `latest` leaf, one level up).
2. Press `E`.
   A raw-JSON editor opens, seeded with the full `PackageManifest`.
3. Replace the buffer with:

```json
{
  "config_version": 1,
  "name": "@example-corp/widget-cli",
  "type": "npm",
  "description": "widget-cli: quarantined 1.5.0 on advisory",
  "versions": [
    { "version": "1.4.2", "mode": "hosted", "frozen": true },
    {
      "version": "1.5.0",
      "mode": "hosted",
      "hidden": true,
      "frozen": true,
      "description": "Supply-chain compromise; unpublished from npm 2026-04-23"
    }
  ]
}
```

![The raw-JSON editor titled Edit: npm/@example-corp/widget-cli, holding the Scenario 1 manifest with 1.4.2 frozen and 1.5.0 hidden and frozen, with Ctrl+S to apply and Esc to discard](../images/tui-json-editor.png)

1. `Ctrl+S` to save.
   The editor closes; the tree rebuilds.
   `@example-corp/widget-cli` now shows two version leaves: `1.4.2` and `1.5.0`.
   The tombstoned version renders with the Hidden indicator in Details.

If the save fails (validation, policy, permissions), the error shows at the bottom of the editor popup and the buffer stays open.
Correct and retry, or `Esc` to discard.

Verification:

- Cursor on `1.5.0` leaf.
  Details pane shows `Hidden: true, Frozen: true`.
  JSON panel shows a scoped one-entry `PackageManifest`, the structure [`bodega pkg export npm @example-corp/widget-cli 1.5.0`](../usage.md#bodega-pkg-export) produces and the structure the web UI delivers for `/api/v1/packages/npm/@example-corp/widget-cli/1.5.0`.
  All three surfaces speak the same JSON.
- Cursor on `1.4.2`.
  Details shows `Frozen: true`, no Hidden.
  This is the version that will serve.

## Scenario 2: relax to latest tracking, keep the tombstone

1. Cursor on the `@example-corp/widget-cli` package header.
2. `E`.
3. Buffer now holds the Scenario 1 entry.
   Replace with:

```json
{
  "config_version": 1,
  "name": "@example-corp/widget-cli",
  "type": "npm",
  "description": "widget-cli: tracking latest, 1.5.0 quarantined",
  "versions": [
    { "version": "latest" },
    {
      "version": "1.5.0",
      "mode": "hosted",
      "hidden": true,
      "frozen": true,
      "description": "Supply-chain compromise; unpublished from npm 2026-04-23"
    }
  ]
}
```

1. `Ctrl+S`.

Tree now shows `latest` and `1.5.0` leaves.
Tombstone remains visible (and hidden); the active version floats.

### Alternative: per-version edit

To change the tombstone entry alone, to update its description say, and leave the `latest` entry untouched, you can scope the edit to a single version:

1. Cursor on the `1.5.0` leaf.
2. `E`.
3. Buffer opens with a one-version `PackageManifest`:

```json
{
  "config_version": 1,
  "name": "@example-corp/widget-cli",
  "type": "npm",
  "versions": [
    {"version": "1.5.0", "hidden": true, "frozen": true, ...}
  ]
}
```

1. Edit, `Ctrl+S`.

Bodega merges the single edited version back into the stored manifest in place, leaving the `latest` entry in the other slot untouched.
Same structure the CLI uses for [`bodega pkg edit npm @example-corp/widget-cli 1.5.0`](../usage.md#bodega-pkg-edit).

## Scenario 3: constrain to `>= 1.5.1`

1. Cursor on the `@example-corp/widget-cli` package header.
2. `E`.
3. Replace with:

```json
{
  "config_version": 1,
  "name": "@example-corp/widget-cli",
  "type": "npm",
  "description": "widget-cli: pinned to >= 1.5.1",
  "versions": [
    {
      "version": "1.5.1",
      "mode": "hosted",
      "version_constraint": "compatible"
    },
    {
      "version": "1.5.0",
      "mode": "hosted",
      "hidden": true,
      "frozen": true,
      "description": "Supply-chain compromise; unpublished from npm 2026-04-23"
    }
  ]
}
```

1. `Ctrl+S`.

Tree now shows `1.5.1` (the constraint-bearer) and `1.5.0` (the tombstone).
Details on the `1.5.1` leaf shows `Constraint: compatible`, which matches the manifest semantics: accept this version or anything higher.

After this save, the server enforces the constraint on the wire.
You can watch the effect from a client terminal with `curl` or an `npm install --dry-run` against a specific below-baseline version, which comes back as HTTP 403.

## Quick toggles (when you don't need the full editor)

For the routine "hide this package / freeze this package" operations, you don't have to open the JSON editor at all:

- Cursor anywhere on a package, press `H` to toggle Hidden on every version of that package.
- Cursor anywhere on a package, press `F` to toggle Frozen on every version of that package.

Both keys act on every marked package when you have marked several.
Neither reaches a single version: to hide one version, open it with `E` on the version leaf and set `"hidden": true`, or run [`bodega pkg hide npm @example-corp/widget-cli 1.5.0`](../usage.md#bodega-pkg-hide) from a shell.

Both operations record audit events with actor attribution the same way the JSON editor does.
Reach for the JSON editor for anything more surgical than a flag flip: adding a constraint, changing version order, editing description text.

## Watching the audit log

The TUI has a dedicated audit-query view.
Press `L` to open the query form (event type, package type, package name, client IP, limit), fill it in and press `Enter`.
The results open in a table that replaces the screen; `Up`/`Down` scroll it and `Esc` or `q` closes it.
The Log pane records only how many events the query returned.

For the scenarios in this walkthrough, set the package name to `@example-corp/widget-cli`.
Each save shows as one `edit` row; pick `edit` as the event type to hide the `create` rows the import wrote.
The table does not show the JSON diff each save recorded.

![The audit results table for @example-corp/widget-cli: three edit rows, one per scenario save, above two create rows, with timestamp, event, type, name and status columns](../images/tui-audit-table.png)

From a shell, [`bodega audit events --type edit --name @example-corp/widget-cli`](../usage.md#bodega-audit-events) lists the same rows.

## What the TUI doesn't do (yet)

- **No per-version `version_constraint` toggle keybinding.** The constraint field requires the JSON editor; there is no `Ctrl+K compat` equivalent.
  That's deliberate; constraints are policy decisions with more knobs than a single keypress can capture.
- **No bulk quarantine.** If you need to tombstone the same version across multiple packages (a transitive-dependency advisory, say), the TUI drives one package at a time.
  Scripted `bodega pkg edit` loops are the right tool for fleet-wide updates; see the [CLI walkthrough](cli.md).
