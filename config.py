"""AIFT configuration: paths, constants, and patterns."""

import os
import re
from typing import Dict, List

VERSION = "0.2.0"
APP_NAME = "AIFT - AI Forensics Tool"

OFFLINE_MODE = False

# Database
DB_DIR = os.path.expanduser("~/.ai-forensics")
DB_PATH = os.path.join(DB_DIR, "aift.db")

# Content limits
CONTENT_PREVIEW_MAX = 500
MAX_FILE_READ_BYTES = 50 * 1024 * 1024  # 50 MB safety limit

# Security: credential patterns to redact
CREDENTIAL_PATTERNS = [
    re.compile(r'sk-[a-zA-Z0-9_-]{20,}'),          # Anthropic/OpenAI API keys
    re.compile(r'key-[a-zA-Z0-9_-]{20,}'),          # Generic API keys
    re.compile(r'ghp_[a-zA-Z0-9]{36,}'),             # GitHub personal tokens
    re.compile(r'gho_[a-zA-Z0-9]{36,}'),             # GitHub OAuth tokens
    re.compile(r'Bearer\s+[a-zA-Z0-9._-]{20,}'),    # Bearer tokens
    re.compile(r'token["\s:=]+[a-zA-Z0-9._-]{20,}', re.IGNORECASE),
    re.compile(r'password["\s:=]+\S+', re.IGNORECASE),
    re.compile(r'secret["\s:=]+\S+', re.IGNORECASE),
    re.compile(r'AKIA[0-9A-Z]{16}'),                 # AWS access key IDs
    re.compile(r'sk_live_[a-zA-Z0-9]{20,}'),         # Stripe secret keys
    re.compile(r'pk_live_[a-zA-Z0-9]{20,}'),         # Stripe publishable keys
    re.compile(r'xoxb-[a-zA-Z0-9-]{20,}'),           # Slack bot tokens
    re.compile(r'xoxp-[a-zA-Z0-9-]{20,}'),           # Slack user tokens
    re.compile(r'github_pat_[a-zA-Z0-9_]{22,}'),      # GitHub fine-grained tokens
    re.compile(r'glpat-[a-zA-Z0-9\-]{20,}'),           # GitLab personal tokens
    re.compile(r'AIza[0-9A-Za-z\-_]{35}'),             # Google Cloud API keys
    re.compile(r'npm_[a-zA-Z0-9]{36}'),                # npm tokens
    re.compile(r'pypi-[a-zA-Z0-9\-_]{16,}'),           # PyPI tokens
    re.compile(r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'),  # JWT tokens
    re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),  # SSH private keys
    re.compile(r'(?=[a-fA-F0-9]*[a-fA-F])(?=[a-fA-F0-9]*[0-9])[a-fA-F0-9]{40,}'),  # Long hex tokens (mixed digits+letters, 40+ chars)
    re.compile(r'(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[0-9])[A-Za-z0-9+/]{40,}={0,2}'),  # Long base64 tokens (mixed case+digits, 40+ chars)
]

# Files that should never have content extracted
CREDENTIAL_FILES = {
    '.env', '.env.local', '.env.production', '.env.development',
    '.env.staging', '.env.test',
    'credentials.json', 'auth.json', 'hosts.yml', '.netrc',
    '.npmrc', '.pypirc', 'token', 'token.json',
    'service-account.json', 'keyfile.json',
    'id_rsa', 'id_ed25519', 'id_ecdsa',
}

def _build_artifact_paths(home: str) -> Dict[str, str]:
    """Build the ARTIFACT_PATHS dict rooted at the given home directory."""
    return {
        "claude_code": os.path.join(home, ".claude"),
        "claude_desktop": os.path.join(home, "Library", "Application Support", "Claude"),
        "chatgpt": os.path.join(home, "Library", "Group Containers", "group.com.openai.chat"),
        "cursor": os.path.join(home, "Library", "Application Support", "Cursor"),
        "chrome": os.path.join(home, "Library", "Application Support", "Google", "Chrome"),
        "safari_history": os.path.join(home, "Library", "Safari", "History.db"),
        "arc": os.path.join(home, "Library", "Application Support", "Arc"),
        "perplexity": os.path.join(home, "Library", "Application Support", "Perplexity"),
        "codex": os.path.join(home, ".codex"),
        "copilot": os.path.join(home, "Library", "Application Support", "GitHub Copilot"),
        "vscode": os.path.join(home, "Library", "Application Support", "Code"),
        "openai_atlas": os.path.join(home, "Library", "Application Support", "com.openai.atlas"),
        "lm_studio": os.path.join(home, ".lmstudio"),
        "cagent": os.path.join(home, ".cagent"),
        "brave": os.path.join(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser"),
        "edge": os.path.join(home, "Library", "Application Support", "Microsoft Edge"),
        "tabnine": os.path.join(home, "Library", "Application Support", "TabNine"),
        "windsurf": os.path.join(home, "Library", "Application Support", "Windsurf"),
        "codeium": os.path.join(home, ".codeium"),
        "continue_dev": os.path.join(home, ".continue"),
        "aider": os.path.join(home, ".aider"),
        "amazon_q": os.path.join(home, ".aws", "amazonq"),
        "amazon_q_cli": os.path.join(home, ".amazonq"),
        "copilot_cli": os.path.join(home, ".copilot"),
        "ollama": os.path.join(home, ".ollama"),
        "jan": os.path.join(home, "jan"),
        "jan_app_support": os.path.join(home, "Library", "Application Support", "Jan"),
        "gpt4all": os.path.join(home, ".local", "share", "nomic.ai", "GPT4All"),
        "msty": os.path.join(home, "Library", "Application Support", "Msty"),
        "raycast": os.path.join(home, "Library", "Application Support", "com.raycast.macos"),
        "notion": os.path.join(home, "Library", "Application Support", "Notion"),
        "poe": os.path.join(home, "Library", "Application Support", "com.quora.poe.electron"),
        "ms_copilot": os.path.join(home, "Library", "Containers", "com.microsoft.copilot"),
        "diffusionbee": os.path.join(home, ".diffusionbee"),
        "comfyui": os.path.join(home, "Library", "Application Support", "ComfyUI"),
        "draw_things": os.path.join(home, "Library", "Containers", "com.liuliu.draw-things"),
        "grammarly": os.path.join(home, "Library", "Application Support", "com.grammarly.ProjectLlama"),
        "pieces": os.path.join(home, "Library", "com.pieces.os"),
        "jetbrains_caches": os.path.join(home, "Library", "Caches", "JetBrains"),
        "warp": os.path.join(home, ".warp"),
        "warp_app_support": os.path.join(home, "Library", "Application Support", "dev.warp.Warp-Stable"),
        "perplexity_container": os.path.join(home, "Library", "Containers", "ai.perplexity.mac"),
        "cody_app": os.path.join(home, "Library", "Application Support", "com.sourcegraph.cody"),
    }


def rebase_home(target_home: str) -> None:
    """Rebase all artifact paths to a different home directory.

    Used for offline / UAC analysis where the original user's home directory
    has been collected to an alternate location (e.g. a mounted image or
    UAC output folder).
    """
    global HOME, OFFLINE_MODE
    HOME = os.path.abspath(target_home)
    OFFLINE_MODE = True
    ARTIFACT_PATHS.update(_build_artifact_paths(HOME))


# Artifact source paths
HOME = os.path.expanduser("~")
ARTIFACT_PATHS = _build_artifact_paths(HOME)

# Browser AI URL patterns for filtering history
AI_URL_PATTERNS = [
    "%chat.openai.com%",
    "%chatgpt.com%",
    "%claude.ai%",
    "%anthropic.com%",
    "%bard.google.com%",
    "%gemini.google.com%",
    "%perplexity.ai%",
    "%copilot.microsoft.com%",
    "%github.com/copilot%",
    "%huggingface.co%",
    "%poe.com%",
    "%character.ai%",
    "%you.com%",
    "%phind.com%",
    "%cursor.sh%",
    "%v0.dev%",
    "%bolt.new%",
    "%replit.com%",
    "%labs.google.com%",
    "%sourcegraph.com%",
    "%codeium.com%",
    "%windsurf.com%",
    "%continue.dev%",
    "%aider.chat%",
    "%lmstudio.ai%",
    "%ollama.com%",
    "%jan.ai%",
    "%gpt4all.io%",
    "%msty.app%",
    "%pieces.app%",
    "%grammarly.com%",
    "%diffusionbee.com%",
    "%comfyui.org%",
    "%raycast.com%",
    "%notion.so%",
    "%tabnine.com%",
    "%brave.com%",
]

# Model identification patterns
MODEL_PATTERNS = [
    re.compile(r'(claude-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(gpt-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(o[1-9]-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(gemini-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(llama-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(mistral-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(command-r[\w.-]*)', re.IGNORECASE),
    # New model patterns
    re.compile(r'(qwen[\w.-]+)', re.IGNORECASE),
    re.compile(r'(deepseek[\w.-]+)', re.IGNORECASE),
    re.compile(r'(phi-[\w.-]+)', re.IGNORECASE),
    re.compile(r'(starcoder[\w.-]+)', re.IGNORECASE),
]
