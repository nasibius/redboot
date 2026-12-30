"""Fixed free project allowlist. No aliases, redirects or paid tool calls."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Model:
    name: str
    rpm: int
    tpm: int
    daily: int


# Keep headroom below the project's RPM / input TPM / RPD. These are local
# ceilings, never a guarantee that Google will accept a particular request.
GEMMA_FAST = Model("gemma-4-26b-a4b-it", 27, 14500, 13000)
GEMMA_LARGE = Model("gemma-4-31b-it", 27, 14500, 13000)
FLASH = Model("gemini-3.5-flash-lite", 12, 220000, 450)
FLASH_BACKUP = Model("gemini-3.1-flash-lite", 12, 220000, 450)
POOL = (GEMMA_FAST, GEMMA_LARGE, FLASH, FLASH_BACKUP)


def preference(profile, history, tokens):
    # Use Flash's larger input allowance for long sessions. Leave its smaller
    # daily allowance free for outages when the prompt fits comfortably.
    if tokens >= 2400:
        return FLASH, FLASH_BACKUP, GEMMA_LARGE, GEMMA_FAST
    if history or profile.mode == "pro":
        return GEMMA_LARGE, GEMMA_FAST, FLASH, FLASH_BACKUP
    return POOL


def estimate(body):
    """Reserve before starting the request. Replace with Google's measured usage on success."""
    turns = [body["system_instruction"], *body["contents"]]
    return sum(8 + (len(turn["parts"][0]["text"].encode("utf-8")) + 2) // 3 for turn in turns)
