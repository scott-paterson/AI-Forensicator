# UAC Integration for AI Forensicator

This directory contains a [UAC (Universal Artifact Collector)](https://github.com/tclahr/uac) YAML profile for collecting macOS AI tool artifacts for offline forensic analysis.

## Workflow

### Step 1: Collect artifacts with UAC on the target machine

Copy the `ai_artifacts.yaml` profile to the UAC `artifacts/` directory on the target macOS system, then run UAC:

```bash
./uac -p ai_artifacts.yaml -o /path/to/output
```

This collects artifacts from 40+ AI tools including:

- **Core AI tools**: Claude Code, Claude Desktop, ChatGPT, OpenAI Atlas, Cursor, Codex, Cagent
- **Browsers**: Chrome, Safari, Arc, Brave, Edge (AI-related history)
- **VS Code extensions**: Copilot, Cline, Roo Code, Supermaven, Cody, TabNine
- **CLI assistants**: Windsurf, Continue.dev, Aider, Amazon Q, Copilot CLI, Codeium
- **Local LLM runners**: Ollama, LM Studio, Jan, GPT4All, Msty
- **Productivity & creative**: Raycast, Notion, Poe, MS Copilot, DiffusionBee, ComfyUI, Draw Things, Grammarly, Pieces, JetBrains AI, Warp, Sourcegraph Cody

SQLite WAL and SHM journal files are included so databases remain readable offline.

### Step 2: Parse with AIFT on the analysis workstation

Point AIFT at the collected home directory using `--target-home`:

```bash
# CLI mode
python3 main.py collect --target-home /path/to/uac_output/ai_artifacts/Users/johndoe

# Dry run first to see which collectors will activate
python3 main.py collect --target-home /path/to/uac_output/ai_artifacts/Users/johndoe --dry-run

# Interactive TUI mode (prompts for target path)
python3 main.py
```

The `--target-home` flag tells AIFT to look for artifacts under the given path instead of the local user's home directory. All 41 collectors will automatically search the rebased paths.

### Step 3: Analyze and export

Once artifacts are ingested into the AIFT database, use the standard commands:

```bash
python3 main.py stats              # Summary statistics
python3 main.py browse             # Browse artifacts
python3 main.py timeline           # Chronological view
python3 main.py search "query"     # Full-text search
python3 main.py export report output.md   # Forensic report
python3 main.py export json output.json   # JSON export
```

## What the UAC profile collects

| Category | Data collected | Excluded |
|----------|---------------|----------|
| Config files | JSON, YAML, plists, preferences | Binary caches (.pak, .dat, .wasm) |
| Conversations | JSONL sessions, SQLite DBs, LevelDB | Electron compiled assets (.crx) |
| Browser history | History SQLite + WAL/SHM journals | Full browser cache |
| Model metadata | Manifests, configs (JSON/YAML) | Model weight blobs (.ckpt, .safetensors, .bin) |
| Image gen tools | Generation configs, logs | Generated images (.png, .jpg) |
| System info | Installed apps list (live only) | — |

All files are capped at 50 MB (10 MB for model runners and creative tools) to keep collection size manageable.

## Also works with disk images

The `--target-home` flag is not UAC-specific. It works with any evidence source that preserves the macOS home directory structure:

```bash
# Mounted forensic image
python3 main.py collect --target-home /Volumes/Evidence/Users/johndoe

# Extracted tar archive
python3 main.py collect --target-home /cases/case001/home/johndoe

# Manual file copy
python3 main.py collect --target-home /evidence/collected_home
```
