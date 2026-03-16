# UAC Integration for AI Forensicator

This directory contains the extended [UAC (Universal Artifact Collector)](https://github.com/tclahr/uac) artifact definition for AI tool forensic collection.

## Setup

The artifact file `ai_assistants.yaml` is deployed to the UAC installation at:

```
~/DFIR/Software/uac-3.2.0/artifacts/files/applications/ai_assistants.yaml
```

It is already referenced by the `macOS.yaml` profile, so no profile changes are needed.

## What was added

The original `ai_assistants.yaml` covered ~10 tools (Claude Desktop, ChatGPT, Copilot, Cursor, Perplexity, browser local storage). The extended version adds 35+ additional artifact sources matching every collector in AIFT:

| Category | Tools added |
|---|---|
| Core AI tools | Claude Code CLI, ChatGPT Group Containers, Codex, Cagent |
| VS Code extensions | globalStorage (Cline, Roo Code, Supermaven, Cody), TabNine |
| CLI assistants | Windsurf, Continue.dev, Aider, Amazon Q, Copilot CLI, Codeium |
| Local LLM runners | Ollama, LM Studio, Jan, GPT4All, Msty |
| Browsers | Brave, Edge, Arc (history DBs with journals) |
| Productivity | Raycast, Notion, Poe, MS Copilot, Grammarly, Pieces, JetBrains AI, Warp, Sourcegraph Cody |
| Creative | DiffusionBee, ComfyUI, Draw Things |

Linux equivalents are included where applicable.

## Workflow

### Step 1: Collect with UAC on the target machine

```bash
cd ~/DFIR/Software/uac-3.2.0
./uac -p macOS.yaml -o /path/to/output
```

The `macOS.yaml` profile includes `ai_assistants.yaml` alongside all other macOS artifacts.

### Step 2: Parse with AIFT on the analysis workstation

Point AIFT at the collected user's home directory within the UAC output:

```bash
# Dry run to see which collectors activate
python3 main.py collect --target-home /path/to/uac_output/[root]/Users/johndoe --dry-run

# Full collection
python3 main.py collect --target-home /path/to/uac_output/[root]/Users/johndoe
```

### Step 3: Analyze and export

```bash
python3 main.py stats                       # Summary statistics
python3 main.py browse                      # Browse artifacts
python3 main.py timeline                    # Chronological view
python3 main.py search "query"              # Full-text search
python3 main.py export report findings.md   # Forensic report
```

## Also works with disk images

The `--target-home` flag works with any evidence source that preserves the macOS home directory structure:

```bash
python3 main.py collect --target-home /Volumes/Evidence/Users/johndoe
python3 main.py collect --target-home /cases/case001/extracted_home
```

## Keeping in sync

The repo copy at `uac/ai_assistants.yaml` is the source of truth. To redeploy after updates:

```bash
cp uac/ai_assistants.yaml ~/DFIR/Software/uac-3.2.0/artifacts/files/applications/ai_assistants.yaml
```
